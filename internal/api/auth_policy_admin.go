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
)

// AuthenticationPolicyAdmin exposes the existing governed, versioned
// algorithm-policy lifecycle. It never issues credentials or grants authority.
type AuthenticationPolicyAdmin struct {
	Verifier          auth.Verifier
	Tenant            string
	AllowOrganisation bool
	Manage            func(context.Context, string, string, string, string, string, auth.AlgorithmPolicy) (*domain.Operation, error)
}

type authenticationPolicyRequest struct {
	ManagerGrant string `json:"manager_grant"`
	Target       string `json:"target_ledger"`
	Action       string `json:"action"`
	Policy       struct {
		ID                    string    `json:"id"`
		Issuer                string    `json:"issuer"`
		EffectiveFrom         time.Time `json:"effective_from"`
		EffectiveUntil        time.Time `json:"effective_until"`
		TokenAlgorithms       []string  `json:"token_algorithms,omitempty"`
		ProofAlgorithms       []string  `json:"proof_algorithms,omitempty"`
		ParticipantAlgorithms []string  `json:"participant_algorithms,omitempty"`
	} `json:"policy"`
}

func (s AuthenticationPolicyAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != "/v1/administration/authentication-policies" || r.Method != http.MethodPost || s.Tenant == "" || s.Manage == nil || len(s.Verifier.PublicKey) != 32 || len(s.Verifier.Key) != 0 {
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
	var req authenticationPolicyRequest
	if dec.Decode(&req) != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var extra interface{}
	if dec.Decode(&extra) != io.EOF || req.ManagerGrant == "" || req.Policy.ID == "" || !allowedAdministrationTarget(req.Target, s.AllowOrganisation) || (req.Action != "issue" && req.Action != "revoke") || req.Policy.Issuer == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	policy := auth.AlgorithmPolicy{Version: req.Policy.ID, EffectiveFrom: req.Policy.EffectiveFrom, EffectiveUntil: req.Policy.EffectiveUntil, TokenAlgorithms: req.Policy.TokenAlgorithms, ProofAlgorithms: req.Policy.ProofAlgorithms, ParticipantAlgorithms: req.Policy.ParticipantAlgorithms}
	op, err := s.Manage(ctx, req.ManagerGrant, req.Target, req.Action, req.Policy.ID, req.Policy.Issuer, policy)
	if err != nil || op == nil {
		http.Error(w, "request rejected", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(op)
}
