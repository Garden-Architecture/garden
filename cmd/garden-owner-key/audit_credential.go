package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
)

// prepareArchitectureAuditCredential creates only one short-lived owner audit
// credential, with no plan/apply/read/material scope and no Product grant.
// An attempt identity is retained so an uncertain result is reconciled.
func prepareArchitectureAuditCredential(ctx context.Context, dir, service, cert, fingerprint, attempt string, key ed25519.PrivateKey, now time.Time) (string, error) {
	tenant, issuer, audience := ownerProfile(dir)
	if tenant != "garden.architecture" || !regexp.MustCompile(`^attempt-[0-9a-f]{24}$`).MatchString(attempt) {
		return "", fmt.Errorf("invalid architecture audit attempt")
	}
	suffix := strings.TrimPrefix(attempt, "attempt-")
	name, tokenName := "architecture-audit-"+suffix+".json", "architecture-audit-token-"+suffix
	credentialID := "credential:owner-audit-" + suffix
	scopes := []string{"ledger.audit-identities:product"}
	state, err := loadNamedSetup(dir, name)
	if os.IsNotExist(err) {
		// Preserve one minute of clock tolerance while limiting the entire
		// recorded authority interval, not just the signed token, to 15 minutes.
		from, until := now.Add(-time.Minute).UTC(), now.Add(14*time.Minute).UTC()
		credential := map[string]interface{}{"id": credentialID, "subject": "owner:local", "participant": "person:owner", "issuer": issuer, "audience": audience, "scopes": scopes, "effective_from": from, "effective_until": until}
		payload, e := json.Marshal(map[string]interface{}{"manager_grant": "grant:owner-manager", "target_ledger": "product", "action": "issue", "credential": credential})
		if e != nil {
			return "", e
		}
		expected := map[string]interface{}{"kind": "participant-credential", "subject": "owner:local", "participant": "person:owner", "issuer": issuer, "audience": audience, "target_ledger": "product", "status": "active", "effective_from": from.Format(time.RFC3339Nano), "effective_until": until.Format(time.RFC3339Nano), "allowed_scopes": interfaces(scopes)}
		state = setupState{Service: service, CertificateFingerprint: fingerprint, CredentialID: credentialID, TokenFile: tokenName, Expires: until.Unix(), Steps: []setupStep{{ID: credentialID, Endpoint: "/v1/administration/credentials", Payload: payload, Expected: expected}}}
		if e = saveNamedSetup(dir, name, state, true); e != nil {
			return "", fmt.Errorf("audit setup state could not be preserved")
		}
	} else if err != nil {
		return "", err
	}
	if state.CertificateFingerprint != fingerprint || state.CredentialID != credentialID || state.TokenFile != tokenName || state.Expires <= now.Unix() || state.Expires > now.Add(15*time.Minute).Unix() || len(state.Steps) != 1 || state.Steps[0].ID != credentialID || state.Steps[0].Endpoint != "/v1/administration/credentials" {
		return "", fmt.Errorf("audit setup conflicts or expired; no change attempted")
	}
	var expected struct {
		Manager    string `json:"manager_grant"`
		Target     string `json:"target_ledger"`
		Action     string `json:"action"`
		Credential struct {
			ID             string    `json:"id"`
			Subject        string    `json:"subject"`
			Participant    string    `json:"participant"`
			Issuer         string    `json:"issuer"`
			Audience       string    `json:"audience"`
			Scopes         []string  `json:"scopes"`
			EffectiveFrom  time.Time `json:"effective_from"`
			EffectiveUntil time.Time `json:"effective_until"`
		} `json:"credential"`
	}
	if json.Unmarshal(state.Steps[0].Payload, &expected) != nil || expected.Manager != "grant:owner-manager" || expected.Target != "product" || expected.Action != "issue" || expected.Credential.ID != credentialID || expected.Credential.Subject != "owner:local" || expected.Credential.Participant != "person:owner" || expected.Credential.Issuer != issuer || expected.Credential.Audience != audience || len(expected.Credential.Scopes) != 1 || expected.Credential.Scopes[0] != scopes[0] || expected.Credential.EffectiveUntil.Unix() != state.Expires || expected.Credential.EffectiveFrom.IsZero() || expected.Credential.EffectiveUntil.Sub(expected.Credential.EffectiveFrom) > 15*time.Minute || !expected.Credential.EffectiveUntil.After(expected.Credential.EffectiveFrom) {
		return "", fmt.Errorf("audit setup payload conflicts; no change attempted")
	}
	if err = reconcileSetup(ctx, dir, name, service, cert, key, now, &state); err != nil {
		return "", err
	}
	principal := auth.Principal{CredentialID: credentialID, Subject: "owner:local", Participant: "person:owner", Tenant: tenant, Issuer: issuer, Audience: audience, Scopes: scopes, IssuedAt: now.Unix(), ExpiresAt: state.Expires}
	if err = ensureToken(ctx, dir, tokenName, principal, key, now); err != nil {
		return "", err
	}
	return tokenName, nil
}

// revokeArchitectureAuditCredential records and reconciles revocation of the
// exact audit credential. An uncertain response is never blindly retried.
func revokeArchitectureAuditCredential(ctx context.Context, dir, service, cert, fingerprint, attempt string, key ed25519.PrivateKey, now time.Time) error {
	tenant, _, _ := ownerProfile(dir)
	if tenant != "garden.architecture" || !regexp.MustCompile(`^attempt-[0-9a-f]{24}$`).MatchString(attempt) {
		return fmt.Errorf("invalid architecture audit attempt")
	}
	suffix := strings.TrimPrefix(attempt, "attempt-")
	credentialID := "credential:owner-audit-" + suffix
	issueName := "architecture-audit-" + suffix + ".json"
	issued, err := loadNamedSetup(dir, issueName)
	if err != nil || issued.CertificateFingerprint != fingerprint || issued.CredentialID != credentialID || len(issued.Steps) != 1 || issued.Steps[0].ID != credentialID || issued.Steps[0].Endpoint != "/v1/administration/credentials" || !issued.Steps[0].Attempted {
		return fmt.Errorf("audit issuance attempt unavailable")
	}
	if !issued.Steps[0].Confirmed {
		// Attempted is durable before dispatch. This reconciliation only reads
		// existing authority; it never repeats issuance, even after expiry.
		if err = reconcileSetup(ctx, dir, issueName, service, cert, key, now, &issued); err != nil || !issued.Steps[0].Confirmed {
			return fmt.Errorf("audit issuance remains uncertain; no revocation attempted")
		}
	}
	name := "architecture-audit-revocation-" + suffix + ".json"
	state, err := loadNamedSetup(dir, name)
	if os.IsNotExist(err) {
		payload, e := json.Marshal(map[string]interface{}{"manager_grant": "grant:owner-manager", "target_ledger": "product", "action": "revoke", "credential": map[string]interface{}{"id": credentialID}})
		if e != nil {
			return e
		}
		state = setupState{Service: service, CertificateFingerprint: fingerprint, CredentialID: credentialID, Steps: []setupStep{{ID: credentialID, Endpoint: "/v1/administration/credentials", Payload: payload, Expected: map[string]interface{}{"kind": "participant-credential", "subject": "owner:local", "participant": "person:owner", "target_ledger": "product", "status": "revoked"}, ChangeKind: "AmendNode"}}}
		if e = saveNamedSetup(dir, name, state, true); e != nil {
			return fmt.Errorf("audit revocation state could not be preserved")
		}
	} else if err != nil {
		return err
	}
	if state.CertificateFingerprint != fingerprint || state.CredentialID != credentialID || len(state.Steps) != 1 || state.Steps[0].ID != credentialID || state.Steps[0].Endpoint != "/v1/administration/credentials" || state.Steps[0].ChangeKind != "AmendNode" {
		return fmt.Errorf("audit revocation conflicts")
	}
	var payload struct {
		Manager    string `json:"manager_grant"`
		Target     string `json:"target_ledger"`
		Action     string `json:"action"`
		Credential struct {
			ID string `json:"id"`
		} `json:"credential"`
	}
	if json.Unmarshal(state.Steps[0].Payload, &payload) != nil || payload.Manager != "grant:owner-manager" || payload.Target != "product" || payload.Action != "revoke" || payload.Credential.ID != credentialID {
		return fmt.Errorf("audit revocation payload conflicts")
	}
	return reconcileSetup(ctx, dir, name, service, cert, key, now, &state)
}
