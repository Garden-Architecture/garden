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

// CredentialAdmin provides a narrowly scoped, authenticated entry point to
// the existing governed People Ledger credential lifecycle. The verifier must
// be asymmetric and its issuer is trusted to authenticate the manager identity.
type CredentialAdmin struct {
	Verifier          auth.Verifier
	Tenant            string
	Manage            func(context.Context, string, string, string, governance.Credential) (*domain.Operation, error)
	AllowOrganisation bool
	AllowDecision     bool
}

type credentialRequest struct {
	ManagerGrant string `json:"manager_grant"`
	Target       string `json:"target_ledger"`
	Action       string `json:"action"`
	Credential   struct {
		ID                        string    `json:"id"`
		Subject                   string    `json:"subject"`
		Participant               string    `json:"participant"`
		Issuer                    string    `json:"issuer"`
		Audience                  string    `json:"audience"`
		Scopes                    []string  `json:"scopes"`
		EffectiveFrom             time.Time `json:"effective_from"`
		EffectiveUntil            time.Time `json:"effective_until"`
		ParticipantPublicKey      string    `json:"participant_public_key,omitempty"`
		ParticipantKeyAlgorithm   string    `json:"participant_key_algorithm,omitempty"`
		ParticipantKeyFingerprint string    `json:"participant_key_fingerprint,omitempty"`
	} `json:"credential"`
}

func (s CredentialAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != "/v1/administration/credentials" || r.Method != http.MethodPost || s.Tenant == "" || s.Manage == nil || len(s.Verifier.PublicKey) != 32 || len(s.Verifier.Key) != 0 {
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
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.DisallowUnknownFields()
	var req credentialRequest
	if d.Decode(&req) != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF || req.ManagerGrant == "" || !allowedDecisionAdministrationTarget(req.Target, s.AllowOrganisation, s.AllowDecision) || (req.Action != "issue" && req.Action != "revoke") || req.Credential.ID == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	c := req.Credential
	credential := governance.Credential{ID: c.ID, Subject: c.Subject, Participant: c.Participant, Issuer: c.Issuer, Audience: c.Audience, AllowedScopes: c.Scopes, EffectiveFrom: c.EffectiveFrom, EffectiveUntil: c.EffectiveUntil, ParticipantPublicKey: c.ParticipantPublicKey, ParticipantKeyAlgorithm: c.ParticipantKeyAlgorithm, ParticipantKeyFingerprint: c.ParticipantKeyFingerprint}
	op, err := s.Manage(ctx, req.ManagerGrant, req.Target, req.Action, credential)
	if err != nil || op == nil {
		http.Error(w, "request rejected", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(op)
}
