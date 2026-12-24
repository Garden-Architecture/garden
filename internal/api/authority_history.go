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

// AuthorityHistoryRead provides a narrow inspection path for an authorized
// manager to reconcile a Trusted Connection operation (node and link) or a
// governed participant-node operation. It does not expose general Ledger
// history or admit any other entity kind.
type AuthorityHistoryRead struct {
	Verifier auth.Verifier
	Tenant   string
	Lookup   func(context.Context, string, string, string) ([]domain.Operation, error)
}

func (s AuthorityHistoryRead) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet || r.URL.Path != "/v1/administration/authority-history" || s.Tenant == "" || s.Lookup == nil || len(s.Verifier.PublicKey) != ed25519.PublicKeySize || len(s.Verifier.Key) != 0 {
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
	for key := range q {
		if key != "manager_grant" && key != "node_id" && key != "link_id" {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
	}
	if len(q) < 2 || len(q) > 3 || len(q["manager_grant"]) != 1 || len(q["node_id"]) != 1 || q.Get("manager_grant") == "" || q.Get("node_id") == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	nodeID, linkID := q.Get("node_id"), ""
	if values, present := q["link_id"]; present {
		if len(values) != 1 || values[0] == "" || !strings.HasPrefix(nodeID, "connection:") || values[0] != "link:connection:"+strings.TrimPrefix(nodeID, "connection:") {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		linkID = values[0]
	} else if strings.HasPrefix(nodeID, "connection:") {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	operations, err := s.Lookup(ctx, q.Get("manager_grant"), nodeID, linkID)
	if err != nil || operations == nil {
		http.Error(w, "authority unavailable or denied", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(operations)
}
