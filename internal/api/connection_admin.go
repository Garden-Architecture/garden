package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
)

// ConnectionAdmin records connection lifecycle facts using the protected
// manager identity. It does not issue credentials or execution authority.
type ConnectionAdmin struct {
	Verifier      auth.Verifier
	Tenant        string
	Manage        func(context.Context, string, string, governance.Connection) (*domain.Operation, error)
	AllowDecision bool
}

type connectionAdminRequest struct {
	ManagerGrant string `json:"manager_grant"`
	Action       string `json:"action"`
	Connection   struct {
		ID             string    `json:"id"`
		Participant    string    `json:"participant,omitempty"`
		TargetLedger   string    `json:"target_ledger"`
		Purpose        string    `json:"purpose,omitempty"`
		Actions        []string  `json:"actions,omitempty"`
		EffectiveFrom  time.Time `json:"effective_from,omitempty"`
		EffectiveUntil time.Time `json:"effective_until,omitempty"`
	} `json:"connection"`
}

func (s ConnectionAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != "/v1/administration/connections" || r.Method != http.MethodPost || s.Tenant == "" || s.Manage == nil || len(s.Verifier.PublicKey) != 32 || len(s.Verifier.Key) != 0 {
		http.Error(w, "unavailable", http.StatusNotFound)
		return
	}
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	ctx, err := s.Verifier.Authenticate(r.Context(), strings.TrimPrefix(header, "Bearer "), "people.grant")
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	principal, _ := auth.FromContext(ctx)
	if principal.Tenant != s.Tenant {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 16385))
	if err != nil || len(body) > 16384 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	var req connectionAdminRequest
	if dec.Decode(&req) != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var extra interface{}
	if dec.Decode(&extra) != io.EOF || req.ManagerGrant == "" || (req.Action != "issue" && req.Action != "revoke") || req.Connection.ID == "" || req.Connection.TargetLedger == "" || (req.Connection.TargetLedger == "decision" && !s.AllowDecision) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	v := req.Connection
	op, err := s.Manage(ctx, req.ManagerGrant, req.Action, governance.Connection{ID: v.ID, Participant: v.Participant, TargetLedger: v.TargetLedger, Purpose: v.Purpose, Actions: v.Actions, EffectiveFrom: v.EffectiveFrom, EffectiveUntil: v.EffectiveUntil})
	if err != nil || op == nil {
		http.Error(w, "request rejected", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(op)
}
