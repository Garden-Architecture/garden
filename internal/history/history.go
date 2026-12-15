// Package history provides a narrow, experimental Node synchronization binding.
// It does not replace Ledger history or establish authority on its own.
package history

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

var ErrDenied = errors.New("history access denied")
var ErrCursor = errors.New("history cursor incompatible or divergent")

type Cursor struct {
	Version  string `json:"version"`
	Tenant   string `json:"tenant"`
	Ledger   string `json:"ledger"`
	Node     string `json:"node"`
	Position int64  `json:"position"`
	Anchor   string `json:"anchor"`
}
type Request struct {
	Node      string  `json:"node"`
	Authority string  `json:"authority"`
	Purpose   string  `json:"purpose"`
	Cursor    *Cursor `json:"cursor,omitempty"`
	Limit     int     `json:"limit,omitempty"`
}
type Event struct {
	Position    int64           `json:"position"`
	OperationID string          `json:"operation_id"`
	PlanID      string          `json:"plan_id"`
	PlanHash    string          `json:"plan_hash"`
	ActorID     string          `json:"actor_id"`
	RecordedAt  time.Time       `json:"recorded_at"`
	Changes     []domain.Change `json:"changes"`
}
type Response struct {
	Version   string       `json:"version"`
	Cursor    Cursor       `json:"cursor"`
	Watermark int64        `json:"watermark"`
	Complete  bool         `json:"complete"`
	Node      *domain.Node `json:"node,omitempty"`
	Events    []Event      `json:"events"`
}

// Authorize must check current authenticated disclosure authority, independently
// of the cursor. False means denied; error means authority unavailable.
type Authorize func(context.Context, auth.Principal, string, string) (bool, error)
type Service struct {
	Tenant, Ledger string
	Store          *store.PostgresStore
	Authorize      Authorize
}

func digest(op *domain.Operation) (string, error) {
	b, e := json.Marshal(op)
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}
func anchor(ctx context.Context, tx store.Tx, position int64) (string, error) {
	if position == 0 {
		return "origin", nil
	}
	op, e := tx.GetOperation(ctx, position)
	if e != nil {
		return "", e
	}
	return digest(op)
}
func (s Service) Read(ctx context.Context, p auth.Principal, r Request) (out Response, err error) {
	if s.Store == nil || s.Authorize == nil || s.Tenant == "" || s.Ledger == "" {
		return out, fmt.Errorf("history unavailable")
	}
	if p.Tenant != s.Tenant || p.Participant == "" || r.Node == "" || len(r.Node) > 512 || r.Authority == "" || r.Purpose == "" || r.Limit < 0 || r.Limit > 100 {
		return out, ErrDenied
	}
	allowed, e := s.Authorize(ctx, p, r.Authority, r.Purpose)
	if e != nil {
		return out, e
	}
	if !allowed {
		return out, ErrDenied
	}
	if r.Limit == 0 {
		r.Limit = 50
	}
	err = store.ReadSnapshot(ctx, s.Store.DB(), func(c context.Context) error {
		tx, e := s.Store.OpenTx(c)
		if e != nil {
			return e
		}
		defer tx.Rollback()
		latest, e := s.Store.ResolveAsOf(c, domain.AsOf{})
		if e != nil {
			return e
		}
		cursor := Cursor{Version: "1", Tenant: s.Tenant, Ledger: s.Ledger, Node: r.Node}
		out = Response{Version: "1", Watermark: latest, Events: []Event{}}
		if r.Cursor == nil {
			n, e := tx.GetNode(c, r.Node, latest)
			if e != nil {
				return e
			}
			out.Node = n
			cursor.Position = latest
			cursor.Anchor, e = anchor(c, tx, latest)
			if e != nil {
				return e
			}
		} else {
			cursor = *r.Cursor
			if cursor.Version != "1" || cursor.Tenant != s.Tenant || cursor.Ledger != s.Ledger || cursor.Node != r.Node || cursor.Position < 0 || cursor.Position > latest {
				return ErrCursor
			}
			a, e := anchor(c, tx, cursor.Position)
			if e != nil || a != cursor.Anchor {
				return ErrCursor
			}
			rows, e := store.Connection(c, s.Store.DB()).QueryContext(c, `SELECT seq FROM operations WHERE seq > $1 AND seq <= $2 ORDER BY seq LIMIT $3`, cursor.Position, latest, r.Limit)
			if e != nil {
				return e
			}
			var positions []int64
			for rows.Next() {
				var n int64
				if e = rows.Scan(&n); e != nil {
					rows.Close()
					return e
				}
				positions = append(positions, n)
			}
			e = rows.Err()
			rows.Close()
			if e != nil {
				return e
			}
			for _, position := range positions {
				if position != cursor.Position+1 {
					return ErrCursor
				}
				op, e := tx.GetOperation(c, position)
				if e != nil {
					return e
				}
				changes := []domain.Change{}
				for _, change := range op.Changes {
					id, isString := change.Payload["node_id"].(string)
					if isString && (change.Kind == domain.ChangeCreateNode || change.Kind == domain.ChangeAmendNode || change.Kind == domain.ChangeRetireNode) && id == r.Node {
						changes = append(changes, change)
					}
				}
				if len(changes) > 0 {
					out.Events = append(out.Events, Event{Position: position, OperationID: op.ID, PlanID: op.PlanID, PlanHash: op.PlanHash, ActorID: op.ActorID, RecordedAt: op.RecordedAt, Changes: changes})
				}
				cursor.Position = position
				cursor.Anchor, e = digest(op)
				if e != nil {
					return e
				}
			}
			if len(positions) == 0 && cursor.Position < latest {
				return ErrCursor
			}
		}
		out.Cursor = cursor
		out.Complete = cursor.Position == latest
		return nil
	})
	return out, err
}
