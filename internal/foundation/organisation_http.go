package foundation

import (
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/store"
)

// OrganisationHandler binds a preprovisioned empty target to one fixed tenant
// and current Organisation manager. No Product or People effect is performed.
type OrganisationHandler struct {
	Verifier                 auth.Verifier
	People, Target           *store.PostgresStore
	Tenant, Owner, ManagerID string
	Now                      func() time.Time
	mu                       sync.Mutex
}

func (h *OrganisationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || r.URL.Path != "/v1/administration/organisation-foundation" || h.Now == nil || len(h.Verifier.PublicKey) != ed25519.PublicKeySize || len(h.Verifier.Key) != 0 {
		http.Error(w, "unavailable", http.StatusNotFound)
		return
	}
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	ctx, err := h.Verifier.Authenticate(r.Context(), strings.TrimPrefix(header, "Bearer "), "garden.genesis")
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1025))
	if err != nil || len(body) > 1024 || strings.TrimSpace(string(body)) != "{}" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err = EstablishOrganisation(ctx, h.People, h.Target, h.Tenant, h.Owner, h.ManagerID, h.Now); err != nil {
		http.Error(w, "foundation unavailable or denied", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "established", "tenant": h.Tenant, "ledger": "organisation", "validator": "garden.organisation.graph.v1"})
}
