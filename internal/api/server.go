// Package api provides a bounded experimental Ledger HTTP boundary.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/gardengate"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/materialblob"
	"garden.local/architecture/internal/store"
)

type Ledger struct {
	Service kernel.Service
	Store   *store.PostgresStore
	Tenant  string
}
type Server struct {
	Verifier        auth.RequestAuthenticator
	Ledgers         map[string]Ledger
	MaterialRoot    string
	CheckConnection func(context.Context, auth.Principal, string, string, string, string) error
}

func (s Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 4 || parts[0] != "v1" || parts[1] != "ledgers" {
		http.NotFound(w, r)
		return
	}
	ledger, ok := s.Ledgers[parts[2]]
	if !ok || ledger.Service == nil || ledger.Store == nil || ledger.Tenant == "" {
		http.Error(w, `{"error":"unavailable"}`, http.StatusNotFound)
		return
	}
	scope := "ledger.read:" + parts[2]
	if parts[3] == "plan" {
		scope = "ledger.plan"
	}
	if parts[3] == "apply" {
		scope = "ledger.apply"
	}
	if parts[3] == "identity-audit" {
		scope = "ledger.audit-identities:" + parts[2]
	}
	if parts[3] == "material-stage" {
		scope = "ledger.stage-material:" + parts[2]
	}
	header := r.Header.Get("Authorization")
	if header == "" {
		http.Error(w, `{"error":"unauthenticated"}`, http.StatusUnauthorized)
		return
	}
	if s.Verifier == nil {
		http.Error(w, `{"error":"unavailable"}`, http.StatusServiceUnavailable)
		return
	}
	ctx, err := s.Verifier.AuthenticateRequest(r, scope)
	if err != nil || ctx == nil {
		var nonce *auth.DPoPNonceRequiredError
		if errors.As(err, &nonce) && nonce.Nonce != "" {
			w.Header().Set("DPoP-Nonce", nonce.Nonce)
			w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
			http.Error(w, `{"error":"use_dpop_nonce"}`, http.StatusUnauthorized)
			return
		}
		if errors.Is(err, auth.ErrAuthenticationUnavailable) {
			http.Error(w, `{"error":"authentication unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
		return
	}
	principal, _ := auth.FromContext(ctx)
	if principal.Tenant != ledger.Tenant {
		http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
		return
	}
	if s.CheckConnection != nil {
		ids, purposes := r.Header.Values("Garden-Connection"), r.Header.Values("Garden-Connection-Purpose")
		if len(ids) != 1 || len(purposes) != 1 || ids[0] == "" || len(ids[0]) > 200 || purposes[0] == "" || len(purposes[0]) > 256 {
			http.Error(w, `{"error":"connection required"}`, http.StatusForbidden)
			return
		}
		action := "read"
		switch parts[3] {
		case "plan":
			action = "plan"
		case "apply", "material-stage":
			action = "apply"
		}
		if err := s.CheckConnection(ctx, principal, ids[0], parts[2], purposes[0], action); err != nil {
			if errors.Is(err, governance.ErrConnectionDenied) {
				http.Error(w, `{"error":"connection denied"}`, http.StatusForbidden)
			} else {
				http.Error(w, `{"error":"connection unavailable"}`, http.StatusServiceUnavailable)
			}
			return
		}
		ctx = gardengate.WithConnection(ctx, ids[0], purposes[0])
	}
	fail := func() { http.Error(w, `{"error":"request rejected"}`, http.StatusBadRequest) }
	decode := func(dst interface{}) error {
		d := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
		d.DisallowUnknownFields()
		if e := d.Decode(dst); e != nil {
			return e
		}
		var tail interface{}
		if e := d.Decode(&tail); e != io.EOF {
			return fmt.Errorf("trailing data")
		}
		return nil
	}
	// A recorded position is qualified by this authenticated Ledger endpoint.
	// Future positions are not evidence of known history.
	readPosition := func() (int64, error) {
		latest, err := ledger.Store.ResolveAsOf(ctx, domain.AsOf{})
		if err != nil {
			return 0, err
		}
		values, present := r.URL.Query()["position"]
		if !present {
			return latest, nil
		}
		if len(values) != 1 || values[0] == "" {
			return 0, fmt.Errorf("invalid position")
		}
		position, err := strconv.ParseInt(values[0], 10, 64)
		if err != nil || position < 0 || position > latest {
			return 0, fmt.Errorf("invalid position")
		}
		return position, nil
	}
	switch parts[3] {
	case "material-stage":
		if r.Method != http.MethodPost || s.MaterialRoot == "" {
			fail()
			return
		}
		digest, size, e := materialblob.Stage(s.MaterialRoot, r.Body)
		if e != nil {
			fail()
			return
		}
		json.NewEncoder(w).Encode(map[string]interface{}{"contentRef": "garden-material://sha256/" + digest, "hash": "sha256:" + digest, "byteSize": size})
	case "material-content":
		if r.Method != http.MethodGet || s.MaterialRoot == "" || r.URL.Query().Get("id") == "" {
			fail()
			return
		}
		position, e := readPosition()
		if e != nil {
			fail()
			return
		}
		tx, e := ledger.Store.OpenTx(ctx)
		if e != nil {
			fail()
			return
		}
		defer tx.Rollback()
		material, e := tx.GetMaterial(ctx, r.URL.Query().Get("id"), position)
		if e != nil {
			fail()
			return
		}
		const prefix = "garden-material://sha256/"
		if !strings.HasPrefix(material.ContentRef, prefix) || material.Hash == nil {
			fail()
			return
		}
		digest := strings.TrimPrefix(material.ContentRef, prefix)
		if *material.Hash != "sha256:"+digest {
			fail()
			return
		}
		data, e := materialblob.Read(s.MaterialRoot, digest)
		if e != nil || (material.ByteSize != nil && *material.ByteSize != int64(len(data))) {
			fail()
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(data)
	case "identity-audit":
		if r.Method != http.MethodPost {
			fail()
			return
		}
		var req struct {
			Candidates []store.IdentityCandidate `json:"candidates"`
		}
		if decode(&req) != nil {
			fail()
			return
		}
		audit, e := ledger.Store.AuditIdentities(ctx, req.Candidates)
		if e != nil {
			fail()
			return
		}
		json.NewEncoder(w).Encode(struct {
			Authority struct {
				Tenant string `json:"tenant"`
				Ledger string `json:"ledger"`
			} `json:"authority"`
			store.IdentityAudit
		}{Authority: struct {
			Tenant string `json:"tenant"`
			Ledger string `json:"ledger"`
		}{Tenant: ledger.Tenant, Ledger: parts[2]}, IdentityAudit: audit})
	case "plan":
		if r.Method != http.MethodPost {
			fail()
			return
		}
		var req struct {
			Intents          []domain.Intent `json:"intents"`
			ExpectedPosition *int64          `json:"expected_position"`
		}
		if decode(&req) != nil || len(req.Intents) == 0 || (req.ExpectedPosition != nil && *req.ExpectedPosition < 0) {
			fail()
			return
		}
		p, e := ledger.Service.Plan(ctx, kernel.PlanRequest{ActorID: principal.Participant, Intents: req.Intents, ExpectedPosition: req.ExpectedPosition})
		if errors.Is(e, kernel.ErrPlanPositionChanged) {
			http.Error(w, "plan position changed", http.StatusConflict)
			return
		}
		if e != nil {
			fail()
			return
		}
		json.NewEncoder(w).Encode(p)
	case "apply":
		if r.Method != http.MethodPost {
			fail()
			return
		}
		var req struct {
			PlanID     string `json:"plan_id"`
			PlanHash   string `json:"plan_hash"`
			ApprovalID string `json:"approval_id"`
		}
		if decode(&req) != nil {
			fail()
			return
		}
		op, e := ledger.Service.Apply(ctx, kernel.ApplyRequest{ActorID: principal.Participant, PlanID: req.PlanID, PlanHash: req.PlanHash, ResolutionID: req.ApprovalID})
		if e != nil {
			fail()
			return
		}
		json.NewEncoder(w).Encode(op)
	case "operation":
		if r.Method != http.MethodGet || r.URL.Query().Get("plan_id") == "" {
			fail()
			return
		}
		var seq int64
		if e := ledger.Store.DB().QueryRowContext(ctx, `SELECT seq FROM operations WHERE plan_id=$1`, r.URL.Query().Get("plan_id")).Scan(&seq); e != nil {
			fail()
			return
		}
		tx, e := ledger.Store.OpenTx(ctx)
		if e != nil {
			fail()
			return
		}
		defer tx.Rollback()
		op, e := tx.GetOperation(ctx, seq)
		if e != nil {
			fail()
			return
		}
		json.NewEncoder(w).Encode(op)
	case "relationships":
		if r.Method != http.MethodGet || r.URL.Query().Get("from") == "" {
			fail()
			return
		}
		position, e := readPosition()
		if e != nil {
			fail()
			return
		}
		tx, e := ledger.Store.OpenTx(ctx)
		if e != nil {
			fail()
			return
		}
		defer tx.Rollback()
		links, e := tx.GetLinksFrom(ctx, r.URL.Query().Get("from"), nil, nil, position)
		if e != nil {
			fail()
			return
		}
		if links == nil {
			links = []domain.Link{}
		}
		json.NewEncoder(w).Encode(struct {
			Authority struct {
				Tenant string `json:"tenant"`
				Ledger string `json:"ledger"`
			} `json:"authority"`
			Position      int64         `json:"position"`
			Relationships []domain.Link `json:"relationships"`
		}{struct {
			Tenant string `json:"tenant"`
			Ledger string `json:"ledger"`
		}{ledger.Tenant, parts[2]}, position, links})
	case "materials":
		if r.Method != http.MethodGet || r.URL.Query().Get("node") == "" {
			fail()
			return
		}
		position, e := readPosition()
		if e != nil {
			fail()
			return
		}
		tx, e := ledger.Store.OpenTx(ctx)
		if e != nil {
			fail()
			return
		}
		defer tx.Rollback()
		materials, e := tx.GetMaterialsForNode(ctx, r.URL.Query().Get("node"), position)
		if e != nil {
			fail()
			return
		}
		if materials == nil {
			materials = []domain.Material{}
		}
		json.NewEncoder(w).Encode(struct {
			Authority struct {
				Tenant string `json:"tenant"`
				Ledger string `json:"ledger"`
			} `json:"authority"`
			Position  int64             `json:"position"`
			Materials []domain.Material `json:"materials"`
		}{struct {
			Tenant string `json:"tenant"`
			Ledger string `json:"ledger"`
		}{ledger.Tenant, parts[2]}, position, materials})
	case "node":
		if r.Method != http.MethodGet || r.URL.Query().Get("id") == "" {
			fail()
			return
		}
		position, e := readPosition()
		if e != nil {
			fail()
			return
		}
		tx, e := ledger.Store.OpenTx(ctx)
		if e != nil {
			fail()
			return
		}
		defer tx.Rollback()
		node, e := tx.GetNode(ctx, r.URL.Query().Get("id"), position)
		if e != nil {
			fail()
			return
		}
		json.NewEncoder(w).Encode(struct {
			Authority struct {
				Tenant string `json:"tenant"`
				Ledger string `json:"ledger"`
			} `json:"authority"`
			Position int64        `json:"position"`
			Node     *domain.Node `json:"node"`
		}{struct {
			Tenant string `json:"tenant"`
			Ledger string `json:"ledger"`
		}{ledger.Tenant, parts[2]}, position, node})
	default:
		http.NotFound(w, r)
	}
}
