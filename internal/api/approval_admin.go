package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
)

type ApprovalRequest struct {
	ApprovalGrant  string    `json:"approval_grant"`
	TargetLedger   string    `json:"target_ledger"`
	DecisionID     string    `json:"decision_id"`
	PlanID         string    `json:"plan_id"`
	PlanHash       string    `json:"plan_hash"`
	Executor       string    `json:"executor"`
	ExecutionGrant string    `json:"execution_grant"`
	Expires        time.Time `json:"expires"`
}

// ApprovalAdmin records only an approval fact. It never executes a plan or
// asserts that an effect or outcome occurred.
type ApprovalAdmin struct {
	Verifier          auth.Verifier
	Tenant            string
	Approve           func(context.Context, ApprovalRequest) (*domain.Operation, error)
	AllowOrganisation bool
}

func (s ApprovalAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != "/v1/administration/approvals" || r.Method != http.MethodPost || s.Tenant == "" || s.Approve == nil || len(s.Verifier.PublicKey) != ed25519.PublicKeySize || len(s.Verifier.Key) != 0 {
		http.Error(w, "unavailable", http.StatusNotFound)
		return
	}
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	ctx, err := s.Verifier.Authenticate(r.Context(), strings.TrimPrefix(header, "Bearer "), "decision.approve")
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	p, _ := auth.FromContext(ctx)
	if p.Tenant != s.Tenant {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 16385))
	if err != nil || len(body) > 16384 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.DisallowUnknownFields()
	var request ApprovalRequest
	if d.Decode(&request) != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF || !allowedAdministrationTarget(request.TargetLedger, s.AllowOrganisation) || request.ApprovalGrant == "" || request.DecisionID == "" || request.PlanID == "" || request.PlanHash == "" || request.Executor == "" || request.ExecutionGrant == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	op, err := s.Approve(ctx, request)
	if err != nil || op == nil {
		http.Error(w, "request rejected", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(op)
}
