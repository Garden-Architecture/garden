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

// ParticipantAdmin exposes governed participant-node creation and revocation
// through the protected People administration boundary.
type ParticipantAdmin struct {
	Verifier          auth.Verifier
	Tenant            string
	Manage            func(context.Context, string, string, string, governance.Participant) (*domain.Operation, error)
	AllowOrganisation bool
}

type participantAdminRequest struct {
	ManagerGrant string `json:"manager_grant"`
	Target       string `json:"target_ledger"`
	Action       string `json:"action"`
	Participant  struct {
		ID    string `json:"id"`
		Title string `json:"title,omitempty"`
	} `json:"participant"`
}

func (s ParticipantAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != "/v1/administration/participants" || r.Method != http.MethodPost || s.Tenant == "" || s.Manage == nil || len(s.Verifier.PublicKey) != ed25519.PublicKeySize || len(s.Verifier.Key) != 0 {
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
	var request participantAdminRequest
	if decoder.Decode(&request) != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var extra interface{}
	if decoder.Decode(&extra) != io.EOF || request.ManagerGrant == "" || !allowedAdministrationTarget(request.Target, s.AllowOrganisation) || (request.Action != "create" && request.Action != "revoke") || request.Participant.ID == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	value := request.Participant
	op, err := s.Manage(ctx, request.ManagerGrant, request.Target, request.Action, governance.Participant{ID: value.ID, Title: value.Title})
	if err != nil || op == nil {
		http.Error(w, "request rejected", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(op)
}
