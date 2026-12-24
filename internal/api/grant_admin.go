package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
)

// GrantAdmin exposes governed grant changes; the durable manager grant, not
// the signing key or endpoint, authorizes each effect.
type GrantAdmin struct {
	Verifier          auth.Verifier
	Tenant            string
	Manage            func(context.Context, string, string, governance.Grant) (*domain.Operation, error)
	AllowOrganisation bool
	AllowDecision     bool
}

func (s GrantAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != "/v1/administration/grants" || r.Method != http.MethodPost || s.Tenant == "" || s.Manage == nil || len(s.Verifier.PublicKey) != ed25519.PublicKeySize || len(s.Verifier.Key) != 0 {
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
	body, err := io.ReadAll(io.LimitReader(r.Body, 16385))
	if err != nil || len(body) > 16384 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var request struct {
		ManagerGrant string `json:"manager_grant"`
		Action       string `json:"action"`
		Grant        struct {
			ID                string                       `json:"id"`
			Subject           string                       `json:"subject"`
			Permission        string                       `json:"permission"`
			TargetLedger      string                       `json:"target_ledger"`
			EffectiveFrom     time.Time                    `json:"effective_from"`
			EffectiveUntil    time.Time                    `json:"effective_until"`
			TargetResource    string                       `json:"target_resource"`
			PolicyVersion     string                       `json:"policy_version"`
			Purpose           string                       `json:"purpose"`
			AllowedResources  []string                     `json:"allowed_resources"`
			AllowedIncrements []string                     `json:"allowed_increments"`
			DescriptionEdits  []governance.DescriptionEdit `json:"description_edits"`
		} `json:"grant"`
	}
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.DisallowUnknownFields()
	if d.Decode(&request) != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF || request.ManagerGrant == "" || request.Grant.ID == "" || !allowedDecisionAdministrationTarget(request.Grant.TargetLedger, s.AllowOrganisation, s.AllowDecision) || (request.Action != "create" && request.Action != "amend" && request.Action != "revoke") {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	g := request.Grant
	grant := governance.Grant{ID: g.ID, Subject: g.Subject, Permission: g.Permission, TargetLedger: g.TargetLedger, EffectiveFrom: g.EffectiveFrom, EffectiveUntil: g.EffectiveUntil, TargetResource: g.TargetResource, PolicyVersion: g.PolicyVersion, Purpose: g.Purpose, AllowedResources: g.AllowedResources, AllowedIncrements: g.AllowedIncrements, DescriptionEdits: g.DescriptionEdits}
	op, err := s.Manage(ctx, request.ManagerGrant, request.Action, grant)
	if err != nil || op == nil {
		http.Error(w, "request rejected", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(op)
}
