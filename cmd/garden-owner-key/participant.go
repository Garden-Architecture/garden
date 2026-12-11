package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/productledger"
)

// setupParticipant creates only a bounded synthetic software identity. The
// signing key and participant token remain in the owner account.
func setupParticipant(ctx context.Context, dir, service, cert, fingerprint string, key ed25519.PrivateKey, now time.Time) (string, error) {
	tokenName := "synthetic-participant-token"
	if state, err := loadNamedSetup(dir, "synthetic-participant-setup.json"); err == nil && state.TokenFile != "" {
		tokenName = state.TokenFile
	} else if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	return setupParticipantNamed(ctx, dir, service, cert, fingerprint, key, now, "synthetic-participant-setup.json", tokenName)
}

func setupParticipantNamed(ctx context.Context, dir, service, cert, fingerprint string, key ed25519.PrivateKey, now time.Time, stateName, tokenName string) (string, error) {
	return setupParticipantWithSeedFingerprint(ctx, dir, service, cert, fingerprint, fingerprint, key, now, stateName, tokenName)
}

func setupParticipantWithSeedFingerprint(ctx context.Context, dir, service, cert, fingerprint, seedFingerprint string, key ed25519.PrivateKey, now time.Time, stateName, tokenName string) (string, error) {
	seed, err := loadSeed(dir)
	if err != nil || !seed.EffectConfirmed || seed.CertificateFingerprint != seedFingerprint || !validSeedPlan(seed.Plan) || !validSeedEffect(seed.EffectEvidence, seed) {
		return "", fmt.Errorf("confirmed synthetic Product unavailable")
	}
	state, err := loadNamedSetup(dir, stateName)
	if os.IsNotExist(err) {
		var random [12]byte
		if _, err = rand.Read(random[:]); err != nil {
			return "", err
		}
		suffix := hex.EncodeToString(random[:])
		from, until := now.Add(-time.Minute).UTC(), now.Add(time.Hour).UTC()
		state = setupState{Service: service, CertificateFingerprint: fingerprint, CredentialID: "credential:software-" + suffix, TokenFile: tokenName, Expires: until.Unix()}
		grantID := "grant:software-" + suffix
		grant := map[string]interface{}{"id": grantID, "subject": "software:synthetic-participant", "permission": "routine", "target_ledger": "product", "effective_from": from, "effective_until": until, "target_resource": "product:synthetic", "policy_version": productledger.RoutinePolicyVersion, "allowed_resources": []string{"job:synthetic"}, "allowed_increments": []string{"F1"}}
		payload, _ := json.Marshal(map[string]interface{}{"manager_grant": "grant:owner-manager", "action": "create", "grant": grant})
		state.Steps = append(state.Steps, setupStep{ID: grantID, Endpoint: "/v1/administration/grants", Payload: payload, Expected: map[string]interface{}{"kind": "authority-grant", "subject": "software:synthetic-participant", "permission": "routine", "target_ledger": "product", "target_resource": "product:synthetic", "policy_version": productledger.RoutinePolicyVersion, "allowed_resources": []interface{}{"job:synthetic"}, "allowed_increments": []interface{}{"F1"}, "status": "active", "effective_from": from.Format(time.RFC3339Nano), "effective_until": until.Format(time.RFC3339Nano)}})
		scopes := []string{"ledger.plan", "ledger.apply", "ledger.read:product"}
		credential := map[string]interface{}{"id": state.CredentialID, "subject": "software:local-participant", "participant": "software:synthetic-participant", "issuer": "local-synthetic-issuer", "audience": "garden-local-synthetic", "scopes": scopes, "effective_from": from, "effective_until": until}
		payload, _ = json.Marshal(map[string]interface{}{"manager_grant": "grant:owner-manager", "target_ledger": "product", "action": "issue", "credential": credential})
		state.Steps = append(state.Steps, setupStep{ID: state.CredentialID, Endpoint: "/v1/administration/credentials", Payload: payload, Expected: map[string]interface{}{"kind": "participant-credential", "subject": "software:local-participant", "participant": "software:synthetic-participant", "issuer": "local-synthetic-issuer", "audience": "garden-local-synthetic", "target_ledger": "product", "status": "active", "effective_from": from.Format(time.RFC3339Nano), "effective_until": until.Format(time.RFC3339Nano), "allowed_scopes": []interface{}{"ledger.plan", "ledger.apply", "ledger.read:product"}}})
		if err = saveNamedSetup(dir, stateName, state, true); err != nil {
			return "", fmt.Errorf("participant setup state could not be preserved")
		}
	} else if err != nil {
		return "", err
	}
	if state.CertificateFingerprint != fingerprint || len(state.Steps) != 2 || state.Expires <= now.Unix() {
		return "", fmt.Errorf("participant setup conflicts or has expired")
	}
	if err = reconcileSetup(ctx, dir, stateName, service, cert, key, now, &state); err != nil {
		return "", err
	}
	p := auth.Principal{CredentialID: state.CredentialID, Subject: "software:local-participant", Participant: "software:synthetic-participant", Tenant: "garden.synthetic", Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Scopes: []string{"ledger.plan", "ledger.apply", "ledger.read:product"}, IssuedAt: now.Unix(), ExpiresAt: state.Expires}
	if state.TokenFile == "" {
		state.TokenFile = "synthetic-participant-token"
	}
	if state.TokenFile != tokenName {
		return "", fmt.Errorf("participant token state conflicts")
	}
	if err = ensureToken(ctx, dir, state.TokenFile, p, key, now); err != nil {
		return "", err
	}
	return state.Steps[0].ID, nil
}

// revokeParticipant records two independent People Ledger lifecycle facts.
// An uncertain response is reconciled before any further request.
func revokeParticipant(ctx context.Context, dir, service, cert, fingerprint string, key ed25519.PrivateKey, now time.Time) error {
	return revokeNamedParticipant(ctx, dir, service, cert, fingerprint, "synthetic-participant-setup.json", "synthetic-participant-revocation.json", key, now)
}

func revokeNamedParticipant(ctx context.Context, dir, service, cert, fingerprint, participantName, name string, key ed25519.PrivateKey, now time.Time) error {
	participant, err := loadNamedSetup(dir, participantName)
	if err != nil || participant.CertificateFingerprint != fingerprint || len(participant.Steps) != 2 || !participant.Steps[0].Confirmed || !participant.Steps[1].Confirmed {
		return fmt.Errorf("participant setup unavailable")
	}
	state, err := loadNamedSetup(dir, name)
	if os.IsNotExist(err) {
		state = setupState{Service: service, CertificateFingerprint: fingerprint, CredentialID: participant.CredentialID, Expires: participant.Expires}
		for _, index := range []int{1, 0} {
			prior := participant.Steps[index]
			expected := make(map[string]interface{}, len(prior.Expected))
			for k, v := range prior.Expected {
				expected[k] = v
			}
			expected["status"] = "revoked"
			var payload []byte
			if index == 1 {
				payload, _ = json.Marshal(map[string]interface{}{"manager_grant": "grant:owner-manager", "target_ledger": "product", "action": "revoke", "credential": map[string]interface{}{"id": prior.ID}})
			} else {
				payload, _ = json.Marshal(map[string]interface{}{"manager_grant": "grant:owner-manager", "action": "revoke", "grant": map[string]interface{}{"id": prior.ID, "target_ledger": "product"}})
			}
			state.Steps = append(state.Steps, setupStep{ID: prior.ID, Endpoint: prior.Endpoint, Payload: payload, Expected: expected, ChangeKind: domain.ChangeAmendNode})
		}
		if err = saveNamedSetup(dir, name, state, true); err != nil {
			return fmt.Errorf("revocation state could not be preserved")
		}
	} else if err != nil {
		return err
	}
	if state.CertificateFingerprint != fingerprint || state.CredentialID != participant.CredentialID || len(state.Steps) != 2 {
		return fmt.Errorf("revocation state conflicts")
	}
	return reconcileSetup(ctx, dir, name, service, cert, key, now, &state)
}
