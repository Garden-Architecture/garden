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

// Handler is intended only for an explicitly provisioned, TLS-protected local
// foundation process. It cannot select a different tenant, owner or Ledger.
type Handler struct {
	Verifier                 auth.Verifier
	People, Product          *store.PostgresStore
	Tenant, Owner, ManagerID string
	Now                      func() time.Time
	mu                       sync.Mutex
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || r.URL.Path != "/v1/administration/foundation" || h.Now == nil || len(h.Verifier.PublicKey) != ed25519.PublicKeySize || len(h.Verifier.Key) != 0 {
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
	receipt, err := EstablishLocalFoundation(ctx, h.People, h.Product, h.Tenant, h.Owner, h.ManagerID, h.Now)
	status := "established"
	if err != nil {
		status = "incomplete"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Status  string            `json:"status"`
		Receipt FoundationReceipt `json:"receipt"`
	}{status, receipt})
}
