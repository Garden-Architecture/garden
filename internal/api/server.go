// Package api provides a bounded experimental Ledger HTTP boundary.
package api

import (
	"context"
	"database/sql"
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
	"garden.local/architecture/internal/history"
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
	// Lifecycle is an optional authority-evaluation composition. It does not
	// execute, fence or record the requested action.
	Lifecycle *gardengate.LifecycleGate
	// PlanOutcome is an opt-in proof for legacy whole-Ledger Plan bases. The
	// deployment must ensure all writers enforce the same serialized Kernel.
	PlanOutcome bool
	// IncrementalHistory is experimental and absent from operational composition.
	IncrementalHistory *history.Service
	ContextHistory     *history.ContextService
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
	case "context-records":
		if r.Method != http.MethodPost || s.ContextHistory == nil || s.ContextHistory.Store != ledger.Store || s.ContextHistory.Tenant != ledger.Tenant || s.ContextHistory.Ledger != parts[2] {
			http.Error(w, `{"error":"records unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		var request history.RecordRequest
		if decode(&request) != nil {
			fail()
			return
		}
		result, err := s.ContextHistory.Records(ctx, principal, request)
		if errors.Is(err, history.ErrDenied) {
			http.Error(w, `{"error":"records restricted"}`, http.StatusForbidden)
			return
		}
		if errors.Is(err, history.ErrCursor) {
			http.Error(w, `{"error":"records changed"}`, http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, `{"error":"records unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(result)
	case "context-navigation":
		if r.Method != http.MethodPost || s.ContextHistory == nil || s.ContextHistory.Store != ledger.Store || s.ContextHistory.Tenant != ledger.Tenant || s.ContextHistory.Ledger != parts[2] {
			http.Error(w, `{"error":"navigation unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		var request history.NavigationRequest
		if decode(&request) != nil {
			fail()
			return
		}
		result, err := s.ContextHistory.Navigate(ctx, principal, request)
		if errors.Is(err, history.ErrDenied) {
			http.Error(w, `{"error":"navigation restricted"}`, http.StatusForbidden)
			return
		}
		if errors.Is(err, history.ErrCursor) {
			http.Error(w, `{"error":"navigation continuity unavailable"}`, http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, `{"error":"navigation unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(result)
	case "context-history":
		if r.Method != http.MethodPost || s.ContextHistory == nil || s.ContextHistory.Store != ledger.Store || s.ContextHistory.Tenant != ledger.Tenant || s.ContextHistory.Ledger != parts[2] {
			http.Error(w, `{"error":"context unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		var request history.ContextRequest
		if decode(&request) != nil {
			fail()
			return
		}
		result, err := s.ContextHistory.Read(ctx, principal, request)
		if errors.Is(err, history.ErrDenied) {
			http.Error(w, `{"error":"context restricted"}`, http.StatusForbidden)
			return
		}
		if errors.Is(err, history.ErrCursor) {
			http.Error(w, `{"error":"context continuity unavailable"}`, http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, `{"error":"context unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(result)
	case "node-history":
		if r.Method != http.MethodPost || s.IncrementalHistory == nil || s.IncrementalHistory.Store != ledger.Store || s.IncrementalHistory.Tenant != ledger.Tenant || s.IncrementalHistory.Ledger != parts[2] {
			http.Error(w, `{"error":"history unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		var request history.Request
		if decode(&request) != nil {
			fail()
			return
		}
		result, err := s.IncrementalHistory.Read(ctx, principal, request)
		if errors.Is(err, history.ErrDenied) {
			http.Error(w, `{"error":"history restricted"}`, http.StatusForbidden)
			return
		}
		if errors.Is(err, history.ErrCursor) {
			http.Error(w, `{"error":"history cursor incompatible"}`, http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, `{"error":"history unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(result)
	case "plan-outcome":
		if r.Method != http.MethodPost || !s.PlanOutcome || s.Lifecycle == nil || s.CheckConnection != nil {
			http.Error(w, `{"error":"plan outcome unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		policyMatches := false
		switch policy := s.Lifecycle.Policy.(type) {
		case gardengate.ProductLifecyclePolicy:
			policyMatches = parts[2] == "product" && policy.Product == ledger.Store && policy.Tenant == ledger.Tenant
		case gardengate.LedgerLifecyclePolicy:
			policyMatches = policy.Target == parts[2] && policy.Ledger == ledger.Store && policy.Tenant == ledger.Tenant
		}
		if !policyMatches {
			http.Error(w, `{"error":"plan outcome unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		fence, ok := ledger.Service.(interface{ LegacyPlanFenceStore() store.Store })
		if !ok || fence.LegacyPlanFenceStore() != ledger.Store {
			http.Error(w, `{"error":"plan outcome unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		var request gardengate.LifecycleRequest
		if decode(&request) != nil || request.Action != gardengate.Reconcile {
			fail()
			return
		}
		var result map[string]interface{}
		var denied bool
		err := ledger.Store.InWriteTransaction(ctx, func(locked context.Context) error {
			decision, err := s.Lifecycle.Evaluate(locked, request)
			if err != nil || decision.Outcome == gardengate.LifecycleUnavailable {
				return fmt.Errorf("authority unavailable")
			}
			if decision.Outcome != gardengate.LifecycleAllow {
				denied = true
				return nil
			}
			tx, err := ledger.Store.OpenTx(locked)
			if err != nil {
				return err
			}
			defer tx.Rollback()
			plan, err := tx.GetPlan(locked, request.PlanID)
			if err != nil || plan.AsOfSeq == nil || plan.Hash != request.PlanHash {
				return fmt.Errorf("plan unavailable")
			}
			var count, seq int64
			err = store.Connection(locked, ledger.Store.DB()).QueryRowContext(locked, `SELECT count(*), COALESCE(max(seq),0) FROM operations WHERE plan_id=$1`, plan.ID).Scan(&count, &seq)
			if err != nil || count > 1 {
				return fmt.Errorf("operation history unavailable or inconsistent")
			}
			position, err := ledger.Store.ResolveAsOf(locked, domain.AsOf{})
			if err != nil {
				return err
			}
			result = map[string]interface{}{"tenant": ledger.Tenant, "ledger": parts[2], "plan_id": plan.ID, "plan_hash": plan.Hash, "basis": *plan.AsOfSeq, "position": position, "state": "unknown", "gate_decision": decision}
			if count == 1 {
				op, err := tx.GetOperation(locked, seq)
				if err != nil || op.PlanID != plan.ID || op.PlanHash != plan.Hash {
					return fmt.Errorf("receipt mismatch")
				}
				result["state"], result["operation"] = "committed", op
			} else if position > *plan.AsOfSeq {
				result["state"] = "stale-non-effect"
			}
			return nil
		})
		if denied {
			http.Error(w, `{"error":"lifecycle action denied"}`, http.StatusForbidden)
			return
		}
		if err != nil {
			http.Error(w, `{"error":"plan outcome unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(result)
	case "lifecycle":
		if r.Method != http.MethodPost || s.Lifecycle == nil || parts[2] != "product" || s.CheckConnection != nil {
			http.Error(w, `{"error":"lifecycle evaluation unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		var request gardengate.LifecycleRequest
		if decode(&request) != nil {
			fail()
			return
		}
		decision, err := s.Lifecycle.Evaluate(ctx, request)
		if err != nil || decision.Outcome == gardengate.LifecycleUnavailable {
			http.Error(w, `{"error":"lifecycle authority unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		if decision.Outcome == gardengate.LifecycleDeny {
			http.Error(w, `{"error":"lifecycle action denied"}`, http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(decision)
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
			if errors.Is(e, sql.ErrNoRows) {
				// This is a point-in-time observation, not a terminal outcome:
				// another transaction may still commit the plan.
				http.Error(w, `{"error":"receipt not currently available","terminal":false}`, http.StatusNotFound)
			} else {
				http.Error(w, `{"error":"history unavailable"}`, http.StatusServiceUnavailable)
			}
			return
		}
		tx, e := ledger.Store.OpenTx(ctx)
		if e != nil {
			http.Error(w, `{"error":"history unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		defer tx.Rollback()
		op, e := tx.GetOperation(ctx, seq)
		if e != nil {
			http.Error(w, `{"error":"history unavailable"}`, http.StatusServiceUnavailable)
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
