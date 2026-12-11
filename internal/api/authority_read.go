package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
)

// AuthorityRead provides a narrow inspection path for an authorized manager
// to reconcile a previously uncertain credential or grant operation.
type AuthorityRead struct {
	Verifier auth.Verifier
	Tenant   string
	Lookup   func(context.Context, string, string) (*domain.Node, error)
}

func (s AuthorityRead) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet || r.URL.Path != "/v1/administration/authority" || s.Tenant == "" || s.Lookup == nil || len(s.Verifier.PublicKey) != ed25519.PublicKeySize || len(s.Verifier.Key) != 0 {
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
	p, _ := auth.FromContext(ctx)
	if p.Tenant != s.Tenant {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	if len(q) != 2 || len(q["manager_grant"]) != 1 || len(q["id"]) != 1 || q.Get("manager_grant") == "" || q.Get("id") == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	node, err := s.Lookup(ctx, q.Get("manager_grant"), q.Get("id"))
	if err != nil || node == nil {
		http.Error(w, "authority unavailable or denied", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(node)
}
