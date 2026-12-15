package history

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sync"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/contextgraph"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

// ContextService is an experimental, bounded, rebuildable server-side cache.
// Its generation invalidates cursors on restart. It does not prove that a
// privileged actor has not changed an earlier retained history prefix.
type ContextService struct {
	Tenant, Ledger string
	Store          *store.PostgresStore
	Authorize      func(context.Context, auth.Principal, string, string, string, string) (bool, error)
	mu             sync.Mutex
	graph          *contextgraph.Graph
	generation     string
	position       int64
	anchor         string
	cached         map[contextKey]contextgraph.Snapshot
	order          []contextKey
}
type ContextCursor struct {
	Version      string `json:"version"`
	Tenant       string `json:"tenant"`
	Ledger       string `json:"ledger"`
	Root         string `json:"root"`
	Relationship string `json:"relationship"`
	Generation   string `json:"generation"`
	Position     int64  `json:"position"`
	Anchor       string `json:"anchor"`
	OperationID  string `json:"operation_id"`
}
type ContextRequest struct {
	Root         string         `json:"root"`
	Relationship string         `json:"relationship"`
	Authority    string         `json:"authority"`
	Purpose      string         `json:"purpose"`
	Cursor       *ContextCursor `json:"cursor,omitempty"`
}
type ContextPatch struct {
	Nodes                []domain.Node     `json:"nodes"`
	Relationships        []domain.Link     `json:"relationships"`
	Materials            []domain.Material `json:"materials"`
	RemovedNodes         []string          `json:"removed_nodes"`
	RemovedRelationships []string          `json:"removed_relationships"`
	RemovedMaterials     []string          `json:"removed_materials"`
}
type ContextResponse struct {
	Version  string                 `json:"version"`
	Cursor   ContextCursor          `json:"cursor"`
	Snapshot *contextgraph.Snapshot `json:"snapshot,omitempty"`
	Patch    *ContextPatch          `json:"patch,omitempty"`
}
type contextKey struct {
	Root, Relationship string
	Position           int64
}

func mapDiff[T any](old, new []T, id func(T) string) ([]T, []string) {
	before, after := map[string]T{}, map[string]T{}
	for _, x := range old {
		before[id(x)] = x
	}
	for _, x := range new {
		after[id(x)] = x
	}
	changes := []T{}
	removed := []string{}
	for _, x := range new {
		v, ok := before[id(x)]
		if !ok || !reflect.DeepEqual(v, x) {
			changes = append(changes, x)
		}
	}
	for _, x := range old {
		if _, ok := after[id(x)]; !ok {
			removed = append(removed, id(x))
		}
	}
	return changes, removed
}
func contextPatch(before, after contextgraph.Snapshot) ContextPatch {
	n, rn := mapDiff(before.Nodes, after.Nodes, func(n domain.Node) string { return n.ID })
	l, rl := mapDiff(before.Relationships, after.Relationships, func(l domain.Link) string { return l.ID })
	m, rm := mapDiff(before.Materials, after.Materials, func(m domain.Material) string { return m.ID })
	return ContextPatch{n, l, m, rn, rl, rm}
}

// These helpers are called under the service mutex. The cache is derived;
// neither its generation nor the last-operation anchor proves full history continuity.
func (s *ContextService) initialize() error {
	if s.graph != nil {
		return nil
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	s.generation = hex.EncodeToString(b[:])
	s.graph = contextgraph.New()
	s.cached = map[contextKey]contextgraph.Snapshot{}
	s.anchor = "origin"
	return nil
}
func (s *ContextService) checkHead(ctx context.Context, tx store.Tx, latest int64) error {
	if latest < s.position {
		return ErrCursor
	}
	previous, err := anchor(ctx, tx, s.position)
	if err != nil || previous != s.anchor {
		return ErrCursor
	}
	return nil
}
func (s *ContextService) advance(ctx context.Context, tx store.Tx, latest int64) error {
	for n := s.position + 1; n <= latest; n++ {
		op, err := tx.GetOperation(ctx, n)
		if err != nil {
			return err
		}
		if err = s.graph.Apply(*op); err != nil {
			return err
		}
		s.position = n
		s.anchor, err = digest(op)
		if err != nil {
			return err
		}
	}
	return nil
}
func (s *ContextService) Read(ctx context.Context, p auth.Principal, r ContextRequest) (out ContextResponse, err error) {
	if s == nil || s.Store == nil || s.Authorize == nil || s.Tenant == "" || s.Ledger == "" {
		return out, fmt.Errorf("context unavailable")
	}
	if p.Tenant != s.Tenant || p.Participant == "" || r.Root == "" || len(r.Root) > 512 || r.Relationship == "" || len(r.Relationship) > 128 || r.Authority == "" || r.Purpose == "" {
		return out, ErrDenied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Recheck after waiting for this derived index. Authorization here is an
	// observation; independent authority can still change during disclosure.
	allowed, e := s.Authorize(ctx, p, r.Authority, r.Purpose, r.Root, r.Relationship)
	if e != nil {
		return out, e
	}
	if !allowed {
		return out, ErrDenied
	}
	if e = s.initialize(); e != nil {
		return out, e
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
		if e = s.checkHead(c, tx, latest); e != nil {
			return e
		}
		if r.Cursor != nil {
			x := r.Cursor
			if x.Version != "1" || x.Tenant != s.Tenant || x.Ledger != s.Ledger || x.Root != r.Root || x.Relationship != r.Relationship || x.Generation != s.generation || x.Position > s.position || x.Position < 0 {
				return ErrCursor
			}
			previous, e := anchor(c, tx, x.Position)
			if e != nil || previous != x.Anchor {
				return ErrCursor
			}
			if x.Position > 0 {
				op, err := tx.GetOperation(c, x.Position)
				if err != nil || op.ID != x.OperationID {
					return ErrCursor
				}
			} else if x.OperationID != "origin" {
				return ErrCursor
			}
			if _, ok := s.cached[contextKey{r.Root, r.Relationship, x.Position}]; !ok {
				return ErrCursor
			}
		}
		if e = s.advance(c, tx, latest); e != nil {
			return e
		}
		snapshot, e := s.graph.Select(r.Root, r.Relationship, 1024)
		if e != nil {
			return e
		}
		operationID := "origin"
		if s.position > 0 {
			op, err := tx.GetOperation(c, s.position)
			if err != nil {
				return err
			}
			operationID = op.ID
		}
		cursor := ContextCursor{Version: "1", Tenant: s.Tenant, Ledger: s.Ledger, Root: r.Root, Relationship: r.Relationship, Generation: s.generation, Position: s.position, Anchor: s.anchor, OperationID: operationID}
		out = ContextResponse{Version: "1", Cursor: cursor}
		if r.Cursor == nil {
			out.Snapshot = &snapshot
		} else {
			previous := s.cached[contextKey{r.Root, r.Relationship, r.Cursor.Position}]
			patch := contextPatch(previous, snapshot)
			out.Patch = &patch
		}
		key := contextKey{r.Root, r.Relationship, s.position}
		if _, ok := s.cached[key]; !ok {
			s.order = append(s.order, key)
		}
		s.cached[key] = snapshot
		if len(s.order) > 128 {
			delete(s.cached, s.order[0])
			s.order = s.order[1:]
		}
		return nil
	})
	return out, err
}

// Navigate returns shallow navigation metadata; the selected root and child
// summaries must be covered by the independently supplied disclosure policy.
// The server-side graph is derived and may be rebuilt; this is not a stream.
type NavigationRequest struct {
	Root         string `json:"root"`
	Relationship string `json:"relationship"`
	Authority    string `json:"authority"`
	Purpose      string `json:"purpose"`
	Limit        int    `json:"limit,omitempty"`
}

// RecordRequest selects a bounded catalog or a qualified endpoint. Authority
// is evaluated again for every page; a changed Ledger position invalidates a
// continuation rather than mixing pages from different authoritative states.
type RecordRequest struct {
	Kind      string                          `json:"kind"`
	Direction string                          `json:"direction,omitempty"`
	Endpoint  *contextgraph.QualifiedEndpoint `json:"endpoint,omitempty"`
	Authority string                          `json:"authority"`
	Purpose   string                          `json:"purpose"`
	Limit     int                             `json:"limit,omitempty"`
	After     string                          `json:"after,omitempty"`
	Position  *int64                          `json:"position,omitempty"`
	Summary   bool                            `json:"summary,omitempty"`
}
type RecordResponse struct {
	Version  string        `json:"version"`
	Tenant   string        `json:"tenant"`
	Ledger   string        `json:"ledger"`
	Position int64         `json:"position"`
	Nodes    []domain.Node `json:"nodes"`
	Next     string        `json:"next,omitempty"`
}

func (s *ContextService) Records(ctx context.Context, p auth.Principal, r RecordRequest) (out RecordResponse, err error) {
	if s == nil || s.Store == nil || s.Authorize == nil || s.Tenant == "" || s.Ledger == "" {
		return out, fmt.Errorf("records unavailable")
	}
	if p.Tenant != s.Tenant || p.Participant == "" || r.Kind == "" || len(r.Kind) > 128 || r.Authority == "" || r.Purpose == "" || r.Limit < 0 || r.Limit > 500 || len(r.After) > 512 || (r.After != "" && r.Position == nil) || (r.Position != nil && *r.Position < 0) {
		return out, ErrDenied
	}
	if r.Endpoint == nil && r.Direction != "" || r.Endpoint != nil && (r.Direction != "from" && r.Direction != "to" || r.Endpoint.Tenant == "" || r.Endpoint.Ledger == "" || r.Endpoint.ID == "" || len(r.Endpoint.Tenant) > 512 || len(r.Endpoint.Ledger) > 512 || len(r.Endpoint.ID) > 512) {
		return out, ErrDenied
	}
	if r.Limit == 0 {
		r.Limit = 100
	}
	selector, err := json.Marshal(struct {
		Direction string                          `json:"direction"`
		Endpoint  *contextgraph.QualifiedEndpoint `json:"endpoint"`
		Summary   bool                            `json:"summary"`
	}{r.Direction, r.Endpoint, r.Summary})
	if err != nil {
		return out, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	allowed, err := s.Authorize(ctx, p, r.Authority, r.Purpose, "catalog:"+r.Kind, string(selector))
	if err != nil {
		return out, err
	}
	if !allowed {
		return out, ErrDenied
	}
	if err = s.initialize(); err != nil {
		return out, err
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
		if r.Position != nil && *r.Position != latest {
			return ErrCursor
		}
		if e = s.checkHead(c, tx, latest); e != nil {
			return e
		}
		if e = s.advance(c, tx, latest); e != nil {
			return e
		}
		nodes, next, e := s.graph.Records(r.Kind, r.Direction, r.Endpoint, r.After, r.Limit)
		if e != nil {
			return e
		}
		if r.Summary {
			for i := range nodes {
				nodes[i].Meta = map[string]interface{}{"ledger_id": nodes[i].Meta["ledger_id"], "resource_type": nodes[i].Meta["resource_type"]}
			}
		}
		out = RecordResponse{Version: "1", Tenant: s.Tenant, Ledger: s.Ledger, Position: latest, Nodes: nodes, Next: next}
		return nil
	})
	return out, err
}

type NavigationResponse struct {
	Version      string                  `json:"version"`
	Tenant       string                  `json:"tenant"`
	Ledger       string                  `json:"ledger"`
	Relationship string                  `json:"relationship"`
	View         contextgraph.Navigation `json:"view"`
}

func (s *ContextService) Navigate(ctx context.Context, p auth.Principal, r NavigationRequest) (out NavigationResponse, err error) {
	if s == nil || s.Store == nil || s.Authorize == nil || s.Tenant == "" || s.Ledger == "" {
		return out, fmt.Errorf("navigation unavailable")
	}
	if p.Tenant != s.Tenant || p.Participant == "" || r.Root == "" || len(r.Root) > 512 || r.Relationship == "" || len(r.Relationship) > 128 || r.Authority == "" || r.Purpose == "" || r.Limit < 0 || r.Limit > 500 {
		return out, ErrDenied
	}
	if r.Limit == 0 {
		r.Limit = 100
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	allowed, e := s.Authorize(ctx, p, r.Authority, r.Purpose, r.Root, r.Relationship)
	if e != nil {
		return out, e
	}
	if !allowed {
		return out, ErrDenied
	}
	if e = s.initialize(); e != nil {
		return out, e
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
		if e = s.checkHead(c, tx, latest); e != nil {
			return e
		}
		if e = s.advance(c, tx, latest); e != nil {
			return e
		}
		view, e := s.graph.Navigate(r.Root, r.Relationship, r.Limit)
		if e != nil {
			return e
		}
		out = NavigationResponse{Version: "1", Tenant: s.Tenant, Ledger: s.Ledger, Relationship: r.Relationship, View: view}
		return nil
	})
	return out, err
}
