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

// IdentityBindingAdmin exposes the governed People Ledger binding lifecycle to
// an asymmetric, tenant-scoped manager credential. It does not accept an IdP
// token as administration authority.
type IdentityBindingAdmin struct {
	Verifier auth.Verifier
	Tenant   string
	Manage   func(context.Context, string, string, string, governance.IdentityBinding) (*domain.Operation, error)
}

type identityBindingRequest struct {
	ManagerGrant string `json:"manager_grant"`
	Target       string `json:"target_ledger"`
	Action       string `json:"action"`
	Binding      struct {
		ID             string    `json:"id"`
		Issuer         string    `json:"issuer"`
		Subject        string    `json:"subject"`
		Participant    string    `json:"participant"`
		Supersedes     string    `json:"supersedes,omitempty"`
		AllowedScopes  []string  `json:"scopes,omitempty"`
		EffectiveFrom  time.Time `json:"effective_from,omitempty"`
		EffectiveUntil time.Time `json:"effective_until,omitempty"`
	} `json:"binding"`
}

func (s IdentityBindingAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != "/v1/administration/identity-bindings" || r.Method != http.MethodPost || s.Tenant == "" || s.Manage == nil || len(s.Verifier.PublicKey) != 32 || len(s.Verifier.Key) != 0 {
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
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	var req identityBindingRequest
	if decoder.Decode(&req) != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var extra interface{}
	if decoder.Decode(&extra) != io.EOF || req.ManagerGrant == "" || req.Target != "product" || (req.Action != "issue" && req.Action != "revoke") || req.Binding.ID == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	value := req.Binding
	binding := governance.IdentityBinding{ID: value.ID, Issuer: value.Issuer, Subject: value.Subject, Participant: value.Participant, Supersedes: value.Supersedes, AllowedScopes: value.AllowedScopes, EffectiveFrom: value.EffectiveFrom, EffectiveUntil: value.EffectiveUntil}
	op, err := s.Manage(ctx, req.ManagerGrant, req.Target, req.Action, binding)
	if err != nil || op == nil {
		http.Error(w, "request rejected", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(op)
}
