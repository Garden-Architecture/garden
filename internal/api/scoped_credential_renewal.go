package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
)

// ScopedCredentialRenewal is an opt-in, routine-only interface. The owning
// People Ledger resolves its standing policy and records the effect.
type ScopedCredentialRenewal struct {
	Verifier auth.RequestAuthenticator
	Target   string
	Renew    func(context.Context, string, string, string, time.Time) (*domain.Operation, error)
}

func (s ScopedCredentialRenewal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost || r.URL.Path != "/v1/scoped-credential-renewal" || s.Verifier == nil || s.Renew == nil || (s.Target != "product" && s.Target != "organisation") {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	scope := "ledger.observe-product:product"
	if s.Target == "organisation" {
		scope = "ledger.observe-entity:organisation"
	}
	ctx, err := s.Verifier.AuthenticateRequest(r, scope)
	if err != nil || ctx == nil {
		if errors.Is(err, auth.ErrAuthenticationUnavailable) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		} else if errors.Is(err, auth.ErrIdentityBindingDenied) {
			http.Error(w, "restricted", http.StatusForbidden)
		} else {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
		}
		return
	}
	var req struct {
		RenewalGrant   string    `json:"renewal_grant"`
		Connection     string    `json:"connection"`
		NewCredential  string    `json:"new_credential"`
		EffectiveUntil time.Time `json:"effective_until"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8193))
	if err != nil || len(body) > 8192 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var extra interface{}
	if decoder.Decode(&extra) != io.EOF || req.RenewalGrant == "" || len(req.RenewalGrant) > 200 || req.Connection == "" || len(req.Connection) > 200 || req.NewCredential == "" || len(req.NewCredential) > 200 || req.EffectiveUntil.IsZero() {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	op, err := s.Renew(ctx, req.RenewalGrant, req.Connection, req.NewCredential, req.EffectiveUntil)
	if err != nil || op == nil {
		http.Error(w, "unavailable or denied", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(op)
}
