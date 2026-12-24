package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/productledger"
)

func pinnedParticipantKey(data []byte, expected string) (string, error) {
	text := strings.TrimSpace(string(data))
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(raw) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(raw) != text {
		return "", fmt.Errorf("invalid participant public key")
	}
	digest := sha256.Sum256(raw)
	if fmt.Sprintf("%x", digest) != expected {
		return "", fmt.Errorf("participant public key fingerprint mismatch")
	}
	return text, nil
}

func revokeRecoveryKeyParticipant(ctx context.Context, dir, service, cert, fingerprint, recovery string, key ed25519.PrivateKey, now time.Time) error {
	if !recoveryParticipantID.MatchString(recovery) {
		return fmt.Errorf("invalid recovery identity")
	}
	suffix := strings.TrimPrefix(recovery, "recovery-")
	return revokeNamedParticipant(ctx, dir, service, cert, fingerprint, "synthetic-recovery-key-"+suffix+".json", "synthetic-recovery-key-revocation-"+suffix+".json", key, now)
}

// setupRecoveryKeyParticipant is a synthetic profile of generic owner-issued
// key binding and standing authority. The participant private key never enters
// this process. Both records have bounded effective intervals.
func setupRecoveryKeyParticipant(ctx context.Context, dir, service, cert, fingerprint, recovery, public string, days int, key ed25519.PrivateKey, now time.Time) (string, string, error) {
	if !recoveryParticipantID.MatchString(recovery) || days < 1 || days > 30 {
		return "", "", fmt.Errorf("invalid recovery key enrollment")
	}
	raw, err := base64.StdEncoding.DecodeString(public)
	if err != nil || len(raw) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(raw) != public {
		return "", "", fmt.Errorf("invalid participant public key")
	}
	seed, err := loadSeed(dir)
	if err != nil || !seed.EffectConfirmed || !validSeedPlan(seed.Plan) || !validSeedEffect(seed.EffectEvidence, seed) || seed.CertificateFingerprint == fingerprint {
		return "", "", fmt.Errorf("confirmed source Product evidence unavailable")
	}
	suffix := strings.TrimPrefix(recovery, "recovery-")
	return setupKeyParticipant(ctx, dir, service, cert, fingerprint, public, days, key, now, "synthetic-recovery-key-"+suffix+".json", "synthetic-recovery-binding-"+suffix+".json", []string{"ledger.plan", "ledger.apply", "ledger.read:product"})
}

func setupSourceKeyParticipant(ctx context.Context, dir, service, cert, fingerprint, public string, key ed25519.PrivateKey, now time.Time) (string, string, error) {
	seed, err := loadSeed(dir)
	if err != nil || !seed.EffectConfirmed || !validSeedPlan(seed.Plan) || !validSeedEffect(seed.EffectEvidence, seed) || seed.CertificateFingerprint != fingerprint {
		return "", "", fmt.Errorf("confirmed source Product evidence unavailable")
	}
	transition, err := loadNamedSeed(dir, "synthetic-validator-transition.json")
	intents := []domain.Intent{{Kind: domain.IntentActivateValidator, Payload: map[string]interface{}{"from": productledger.ValidatorID, "to": productledger.SelectedVersionValidatorID}}}
	var op domain.Operation
	if err != nil || transition.CertificateFingerprint != fingerprint || !transition.EffectConfirmed || !validExactSyntheticPlan(transition.Plan, intents) || !validSeedEffect(transition.EffectEvidence, transition) || json.Unmarshal(transition.EffectEvidence, &op) != nil || op.ValidatorID != productledger.ValidatorID {
		return "", "", fmt.Errorf("confirmed validator transition evidence unavailable")
	}
	return setupKeyParticipant(ctx, dir, service, cert, fingerprint, public, 7, key, now, "synthetic-source-key.json", "synthetic-source-binding.json", []string{"ledger.plan", "ledger.apply", "ledger.read:product", "ledger.audit-identities:product", "ledger.stage-material:product"})
}

func architectureJobScope(value string) ([]string, error) {
	jobs := strings.Split(value, ",")
	if len(jobs) == 0 || len(jobs) > 64 {
		return nil, fmt.Errorf("invalid Job scope")
	}
	seen := map[string]bool{}
	for _, job := range jobs {
		if !regexp.MustCompile(`^GA-J[0-9]{2}\.[0-9]+$`).MatchString(job) || seen[job] {
			return nil, fmt.Errorf("invalid Job scope")
		}
		seen[job] = true
	}
	return jobs, nil
}

func setupKeyParticipant(ctx context.Context, dir, service, cert, fingerprint, public string, days int, key ed25519.PrivateKey, now time.Time, name, bindingName string, scopes []string) (string, string, error) {
	return setupScopedKeyParticipant(ctx, dir, service, cert, fingerprint, public, days, key, now, name, bindingName, scopes, "software:synthetic-participant", "product:synthetic", []string{"job:synthetic"}, []string{"F1"})
}

// participantValidity preserves the local profile's small clock-skew allowance
// without making an architecture participant's recorded grant exceed its
// stated number of days. Other profiles keep their existing expiry behavior.
func participantValidity(tenant string, now time.Time, days int) (time.Time, time.Time) {
	from := now.Add(-time.Minute).UTC()
	until := now.Add(time.Duration(days) * 24 * time.Hour).UTC()
	if tenant == "garden.architecture" || strings.HasPrefix(tenant, "garden.named.") {
		until = from.Add(time.Duration(days) * 24 * time.Hour)
	}
	return from, until
}

func setupScopedKeyParticipant(ctx context.Context, dir, service, cert, fingerprint, public string, days int, key ed25519.PrivateKey, now time.Time, name, bindingName string, scopes []string, participant, product string, jobs, increments []string) (string, string, error) {
	tenant, issuer, audience := ownerProfile(dir)
	raw, err := base64.StdEncoding.DecodeString(public)
	if err != nil || len(raw) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(raw) != public || days < 1 || days > 30 {
		return "", "", fmt.Errorf("invalid participant key enrollment")
	}
	normalized, err := auth.NormalizeParticipantPublicKey(auth.ParticipantAlgorithmEd25519, raw)
	if err != nil {
		return "", "", fmt.Errorf("invalid participant key enrollment")
	}
	state, err := loadNamedSetup(dir, name)
	if os.IsNotExist(err) {
		var random [12]byte
		if _, err = rand.Read(random[:]); err != nil {
			return "", "", err
		}
		id := hex.EncodeToString(random[:])
		from, until := participantValidity(tenant, now, days)
		state = setupState{Service: service, CertificateFingerprint: fingerprint, CredentialID: "credential:key-" + id, TokenFile: bindingName, Expires: until.Unix()}
		grantID := "grant:key-" + id
		grant := map[string]interface{}{"id": grantID, "subject": participant, "permission": "routine", "target_ledger": "product", "effective_from": from, "effective_until": until, "target_resource": product, "policy_version": productledger.RoutinePolicyVersion, "allowed_resources": jobs, "allowed_increments": increments}
		payload, _ := json.Marshal(map[string]interface{}{"manager_grant": "grant:owner-manager", "action": "create", "grant": grant})
		state.Steps = append(state.Steps, setupStep{ID: grantID, Endpoint: "/v1/administration/grants", Payload: payload, Expected: map[string]interface{}{"kind": "authority-grant", "subject": participant, "permission": "routine", "target_ledger": "product", "target_resource": product, "policy_version": productledger.RoutinePolicyVersion, "allowed_resources": interfaces(jobs), "allowed_increments": interfaces(increments), "status": "active", "effective_from": from.Format(time.RFC3339Nano), "effective_until": until.Format(time.RFC3339Nano)}})
		credential := map[string]interface{}{"id": state.CredentialID, "subject": "software:local-participant", "participant": participant, "issuer": issuer, "audience": audience, "scopes": scopes, "effective_from": from, "effective_until": until, "participant_public_key": public, "participant_key_algorithm": normalized.Algorithm, "participant_key_fingerprint": normalized.Fingerprint}
		payload, _ = json.Marshal(map[string]interface{}{"manager_grant": "grant:owner-manager", "target_ledger": "product", "action": "issue", "credential": credential})
		state.Steps = append(state.Steps, setupStep{ID: state.CredentialID, Endpoint: "/v1/administration/credentials", Payload: payload, Expected: map[string]interface{}{"kind": "participant-credential", "subject": "software:local-participant", "participant": participant, "issuer": issuer, "audience": audience, "target_ledger": "product", "status": "active", "effective_from": from.Format(time.RFC3339Nano), "effective_until": until.Format(time.RFC3339Nano), "allowed_scopes": interfaces(scopes), "participant_public_key": public, "participant_key_algorithm": normalized.Algorithm, "participant_key_fingerprint": normalized.Fingerprint}})
		if err = saveNamedSetup(dir, name, state, true); err != nil {
			return "", "", err
		}
	} else if err != nil {
		return "", "", err
	}
	if state.CertificateFingerprint != fingerprint || len(state.Steps) != 2 || state.Expires <= now.Unix() || state.Steps[1].Expected["participant_public_key"] != public || state.Steps[1].Expected["participant_key_algorithm"] != normalized.Algorithm || state.Steps[1].Expected["participant_key_fingerprint"] != normalized.Fingerprint || state.TokenFile != bindingName || state.Steps[0].Expected["subject"] != participant || state.Steps[0].Expected["target_resource"] != product || !reflect.DeepEqual(state.Steps[0].Expected["allowed_resources"], interfaces(jobs)) || !reflect.DeepEqual(state.Steps[0].Expected["allowed_increments"], interfaces(increments)) || !reflect.DeepEqual(state.Steps[1].Expected["allowed_scopes"], interfaces(scopes)) {
		return "", "", fmt.Errorf("recovery key enrollment conflicts or expired")
	}
	if err = reconcileSetup(ctx, dir, name, service, cert, key, now, &state); err != nil {
		return "", "", err
	}
	config := map[string]interface{}{"credential_id": state.CredentialID, "subject": "software:local-participant", "participant": participant, "tenant": tenant, "issuer": issuer, "audience": audience, "scopes": scopes, "effective_until": state.Expires, "algorithm": normalized.Algorithm, "fingerprint": normalized.Fingerprint}
	data, err := json.Marshal(config)
	if err != nil {
		return "", "", err
	}
	path := filepath.Join(dir, bindingName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		info, e := os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return "", "", fmt.Errorf("existing binding unavailable")
		}
		existing, e := os.ReadFile(path)
		if e != nil || !bytes.Equal(existing, data) {
			return "", "", fmt.Errorf("existing binding conflicts")
		}
	} else if err != nil {
		return "", "", err
	} else {
		if _, err = f.Write(data); err != nil {
			f.Close()
			return "", "", err
		}
		if err = f.Sync(); err != nil {
			f.Close()
			return "", "", err
		}
		if err = f.Close(); err != nil {
			return "", "", err
		}
	}
	return state.Steps[0].ID, bindingName, nil
}

func interfaces(values []string) []interface{} {
	result := make([]interface{}, len(values))
	for i, value := range values {
		result[i] = value
	}
	return result
}
