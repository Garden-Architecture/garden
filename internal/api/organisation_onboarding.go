package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
)

// OrganisationOnboardingAdmin is disabled unless explicitly composed by the
// operator. Authentication alone is insufficient: the exact body also needs
// the recorded owner's separate, domain-separated signature.
type OrganisationOnboardingAdmin struct {
	Tenant   string
	Verifier auth.Verifier
	Apply    func(context.Context, governance.OrganisationOnboarding, string) (*domain.Operation, error)
	Inspect  func(context.Context, governance.OrganisationOnboarding, string) (string, *domain.Operation, error)
}

func (s OrganisationOnboardingAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || r.URL.Path != "/v1/administration/organisation-onboarding" || s.Tenant == "" || s.Apply == nil || len(s.Verifier.PublicKey) != ed25519.PublicKeySize || len(s.Verifier.Key) != 0 {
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
	principal, ok := auth.FromContext(ctx)
	if !ok || principal.Tenant != s.Tenant {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	d := json.NewDecoder(io.LimitReader(r.Body, 16385))
	d.DisallowUnknownFields()
	var body struct {
		Request   governance.OrganisationOnboarding `json:"request"`
		Signature string                            `json:"signature"`
	}
	if err = d.Decode(&body); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF || body.Signature == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if r.URL.RawQuery == "mode=inspect" {
		if s.Inspect == nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		state, op, err := s.Inspect(ctx, body.Request, body.Signature)
		if err != nil {
			http.Error(w, "inspection unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			State     string            `json:"state"`
			Operation *domain.Operation `json:"operation,omitempty"`
		}{state, op})
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	op, err := s.Apply(ctx, body.Request, body.Signature)
	if err != nil || op == nil {
		http.Error(w, "request rejected", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(op)
}
