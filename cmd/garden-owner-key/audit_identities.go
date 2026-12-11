package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/store"
)

type auditResponse struct {
	Authority struct {
		Tenant string `json:"tenant"`
		Ledger string `json:"ledger"`
	} `json:"authority"`
	Position    int64                      `json:"position"`
	Entries     []store.IdentityAuditEntry `json:"entries"`
	ScopeProbes map[string]int             `json:"scopeProbes,omitempty"`
}

// auditArchitectureIdentities submits only identities, not Product content,
// using the owner-held audit-only credential. A result is not a reservation.
func auditArchitectureIdentities(ctx context.Context, dir, service, cert, fingerprint, attempt string, key ed25519.PrivateKey, input io.Reader, now time.Time) (auditResponse, error) {
	var result auditResponse
	if tenant, _, _ := ownerProfile(dir); tenant != "garden.architecture" || !localService(service) || !regexp.MustCompile(`^attempt-[0-9a-f]{24}$`).MatchString(attempt) {
		return result, fmt.Errorf("invalid audit configuration")
	}
	suffix := strings.TrimPrefix(attempt, "attempt-")
	state, err := loadNamedSetup(dir, "architecture-audit-"+suffix+".json")
	if err != nil || state.CertificateFingerprint != fingerprint || state.CredentialID != "credential:owner-audit-"+suffix || state.TokenFile != "architecture-audit-token-"+suffix || state.Expires <= now.Unix() || len(state.Steps) != 1 || !state.Steps[0].Confirmed {
		return result, fmt.Errorf("confirmed audit credential unavailable")
	}
	token, err := protectedRead(filepath.Join(dir, state.TokenFile), 8192)
	if err != nil {
		return result, fmt.Errorf("audit credential unavailable")
	}
	verifier := auth.Verifier{PublicKey: key.Public().(ed25519.PublicKey), Issuer: "local-architecture-issuer", Audience: "garden-local-architecture", Now: func() time.Time { return now }}
	verified, err := verifier.Authenticate(ctx, strings.TrimSpace(string(token)), "ledger.audit-identities:product")
	if err != nil {
		return result, fmt.Errorf("audit credential unavailable")
	}
	principal, ok := auth.FromContext(verified)
	if !ok || principal.Tenant != "garden.architecture" || principal.Subject != "owner:local" || principal.Participant != "person:owner" || principal.CredentialID != state.CredentialID || principal.ExpiresAt != state.Expires || len(principal.Scopes) != 1 || principal.Scopes[0] != "ledger.audit-identities:product" {
		return result, fmt.Errorf("audit credential conflicts")
	}
	var request struct {
		Candidates []store.IdentityCandidate `json:"candidates"`
	}
	decoder := json.NewDecoder(io.LimitReader(input, 2<<20))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil {
		return result, fmt.Errorf("invalid audit candidates")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF || len(request.Candidates) == 0 || len(request.Candidates) > 10000 {
		return result, fmt.Errorf("invalid audit candidates")
	}
	seen := map[store.IdentityCandidate]bool{}
	for _, item := range request.Candidates {
		if (item.Kind != "node" && item.Kind != "link" && item.Kind != "material") || strings.TrimSpace(item.ID) == "" || len(item.ID) > 512 || seen[item] {
			return result, fmt.Errorf("invalid audit candidates")
		}
		seen[item] = true
	}
	transport, err := pinnedTransport(cert)
	if err != nil {
		return result, err
	}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("redirect refused") }}
	// GET is intentionally used for all probes: the mutation endpoints reject
	// this method even if a scope check is broken, so the probes cannot create a
	// plan, effect or staged Material. Authorization must reject first.
	result.ScopeProbes = map[string]int{}
	for _, probe := range []struct{ label, path string }{{"read", "node?id=audit-scope-probe"}, {"plan", "plan"}, {"apply", "apply"}, {"material-stage", "material-stage"}} {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, service+"/v1/ledgers/product/"+probe.path, nil)
		if e != nil {
			return auditResponse{}, fmt.Errorf("audit scope check unavailable")
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		response, e := client.Do(req)
		if e != nil {
			return auditResponse{}, fmt.Errorf("audit scope check unavailable")
		}
		response.Body.Close()
		if response.StatusCode != http.StatusUnauthorized && response.StatusCode != http.StatusForbidden {
			return auditResponse{}, fmt.Errorf("audit scope check failed")
		}
		result.ScopeProbes[probe.label] = response.StatusCode
	}
	var position int64 = -1
	for start := 0; start < len(request.Candidates); start += 512 {
		end := start + 512
		if end > len(request.Candidates) {
			end = len(request.Candidates)
		}
		batch := request.Candidates[start:end]
		body, _ := json.Marshal(struct {
			Candidates []store.IdentityCandidate `json:"candidates"`
		}{batch})
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, service+"/v1/ledgers/product/identity-audit", bytes.NewReader(body))
		if e != nil {
			return auditResponse{}, fmt.Errorf("audit request unavailable")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		response, e := client.Do(req)
		if e != nil {
			return auditResponse{}, fmt.Errorf("audit unavailable")
		}
		if response.StatusCode != http.StatusOK {
			response.Body.Close()
			return auditResponse{}, fmt.Errorf("audit unavailable or denied")
		}
		var chunk auditResponse
		d := json.NewDecoder(io.LimitReader(response.Body, 2<<20))
		d.DisallowUnknownFields()
		e = d.Decode(&chunk)
		var trailing any
		if e == nil && d.Decode(&trailing) != io.EOF {
			e = fmt.Errorf("trailing data")
		}
		response.Body.Close()
		if e != nil || chunk.Authority.Tenant != "garden.architecture" || chunk.Authority.Ledger != "product" || chunk.Position < 0 || (position >= 0 && position != chunk.Position) || len(chunk.Entries) != len(batch) {
			return auditResponse{}, fmt.Errorf("audit response conflicts")
		}
		for i, entry := range chunk.Entries {
			if entry.IdentityCandidate != batch[i] {
				return auditResponse{}, fmt.Errorf("audit response conflicts")
			}
		}
		position = chunk.Position
		result.Entries = append(result.Entries, chunk.Entries...)
	}
	result.Position = position
	result.Authority.Tenant = "garden.architecture"
	result.Authority.Ledger = "product"
	return result, nil
}
