package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
)

type setupStep struct {
	ID           string                 `json:"id"`
	Endpoint     string                 `json:"endpoint"`
	Payload      json.RawMessage        `json:"payload"`
	Expected     map[string]interface{} `json:"expected"`
	ChangeKind   string                 `json:"change_kind,omitempty"`
	Attempted    bool                   `json:"attempted"`
	Confirmed    bool                   `json:"confirmed"`
	EvidenceKind string                 `json:"evidence_kind,omitempty"`
	Evidence     json.RawMessage        `json:"evidence,omitempty"`
}
type setupState struct {
	Service                string      `json:"service"`
	CertificateFingerprint string      `json:"certificate_fingerprint"`
	CredentialID           string      `json:"credential_id"`
	TokenFile              string      `json:"token_file,omitempty"`
	Expires                int64       `json:"expires"`
	Steps                  []setupStep `json:"steps"`
}

func saveSetup(dir string, state setupState, initial bool) error {
	return saveNamedSetup(dir, "synthetic-setup.json", state, initial)
}

func saveNamedSetup(dir, name string, state setupState, initial bool) error {
	path := filepath.Join(dir, name)
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	var suffix [12]byte
	if _, err = rand.Read(suffix[:]); err != nil {
		return err
	}
	temp := filepath.Join(dir, "setup-pending-"+hex.EncodeToString(suffix[:]))
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if initial {
		// A hard link provides an exclusive first install without replacing state.
		if err = os.Link(temp, path); err != nil {
			return err
		}
		return os.Remove(temp)
	}
	return os.Rename(temp, path)
}

func loadSetup(dir string) (setupState, error) {
	return loadNamedSetup(dir, "synthetic-setup.json")
}

func loadNamedSetup(dir, name string) (setupState, error) {
	var result setupState
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return result, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return result, fmt.Errorf("unsafe setup state")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 65536 {
		return result, fmt.Errorf("setup state unavailable")
	}
	if err = json.Unmarshal(data, &result); err != nil {
		return result, fmt.Errorf("invalid setup state")
	}
	return result, nil
}

func ownerProfile(dir string) (tenant, issuer, audience string) {
	if filepath.Base(dir) == ".garden-owner-architecture" {
		return "garden.architecture", "local-architecture-issuer", "garden-local-architecture"
	}
	return "garden.synthetic", "local-synthetic-issuer", "garden-local-synthetic"
}

func setupRequest(service, cert, endpoint string, payload interface{}) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	r := adminCallRequest{Service: service, CertificateFile: cert, Endpoint: endpoint, Tenant: "garden.synthetic", Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Subject: "owner:local", Participant: "person:owner", Payload: raw}
	return json.Marshal(r)
}

func reconcileSetup(ctx context.Context, dir, name, service, cert string, key ed25519.PrivateKey, now time.Time, state *setupState) error {
	tenant, issuer, audience := ownerProfile(dir)
	for i := range state.Steps {
		step := &state.Steps[i]
		if step.Attempted {
			request := adminCallRequest{Service: service, CertificateFile: cert, Endpoint: "/v1/administration/authority", Tenant: tenant, Issuer: issuer, Audience: audience, Subject: "owner:local", Participant: "person:owner", ManagerGrant: "grant:owner-manager", RecordID: step.ID}
			data, _ := json.Marshal(request)
			result, e := callAdmin(ctx, key, bytes.NewReader(data), now)
			if e != nil {
				return fmt.Errorf("previous administration outcome is uncertain; no retry performed")
			}
			var node domain.Node
			if json.Unmarshal(result, &node) != nil || node.ID != step.ID {
				return fmt.Errorf("authority reconciliation failed")
			}
			for field, value := range step.Expected {
				if !reflect.DeepEqual(node.Meta[field], value) {
					return fmt.Errorf("existing authority conflicts; no change attempted")
				}
			}
			step.Confirmed = true
			if step.EvidenceKind == "" {
				step.EvidenceKind = "authority-read"
				step.Evidence = append(json.RawMessage(nil), result...)
			}
			if e = saveNamedSetup(dir, name, *state, false); e != nil {
				return e
			}
			continue
		}
		step.Attempted = true
		if err := saveNamedSetup(dir, name, *state, false); err != nil {
			return err
		}
		data, e := json.Marshal(adminCallRequest{Service: service, CertificateFile: cert, Endpoint: step.Endpoint, Tenant: tenant, Issuer: issuer, Audience: audience, Subject: "owner:local", Participant: "person:owner", Payload: step.Payload})
		if e != nil {
			return e
		}
		result, e := callAdmin(ctx, key, bytes.NewReader(data), now)
		if e != nil {
			return fmt.Errorf("administration outcome is uncertain; recorded state retained")
		}
		var operation domain.Operation
		expectedKind := step.ChangeKind
		if expectedKind == "" {
			expectedKind = domain.ChangeCreateNode
		}
		if json.Unmarshal(result, &operation) != nil || operation.Validate() != nil || operation.ActorID != "person:owner" || len(operation.Changes) != 1 || operation.Changes[0].Kind != expectedKind || operation.Changes[0].Payload["node_id"] != step.ID {
			return fmt.Errorf("administration receipt conflicts; retained state requires reconciliation")
		}
		meta, _ := operation.Changes[0].Payload["meta"].(map[string]interface{})
		for field, value := range step.Expected {
			if !reflect.DeepEqual(meta[field], value) {
				return fmt.Errorf("administration receipt conflicts; retained state requires reconciliation")
			}
		}
		step.Confirmed = true
		step.EvidenceKind = "operation-receipt"
		step.Evidence = append(json.RawMessage(nil), result...)
		if e = saveNamedSetup(dir, name, *state, false); e != nil {
			return e
		}
	}
	return nil
}

func ensureToken(ctx context.Context, dir, name string, principal auth.Principal, key ed25519.PrivateKey, now time.Time) error {
	token, err := auth.SignEd25519(principal, key)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		info, e := os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return fmt.Errorf("existing token is unavailable or unsafe")
		}
		existing, e := os.ReadFile(path)
		if e != nil || len(existing) > 8192 {
			return fmt.Errorf("existing token unavailable")
		}
		verifier := auth.Verifier{PublicKey: key.Public().(ed25519.PublicKey), Issuer: principal.Issuer, Audience: principal.Audience, Now: func() time.Time { return now }}
		if len(principal.Scopes) == 0 {
			return fmt.Errorf("credential scope unavailable")
		}
		verified, e := verifier.Authenticate(ctx, string(bytes.TrimSpace(existing)), principal.Scopes[0])
		if e != nil {
			return fmt.Errorf("existing token expired or invalid")
		}
		prior, _ := auth.FromContext(verified)
		if prior.CredentialID != principal.CredentialID || prior.Subject != principal.Subject || prior.Participant != principal.Participant || prior.Tenant != principal.Tenant || prior.ExpiresAt != principal.ExpiresAt || !reflect.DeepEqual(prior.Scopes, principal.Scopes) {
			return fmt.Errorf("existing token conflicts")
		}
		return nil
	}
	if err != nil {
		return err
	}
	if _, err = f.WriteString(token + "\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// setupOwner establishes only short-lived synthetic owner grants and a bound
// credential. An attempted request with an uncertain result is reconciled
// against recorded authority and never blindly retried.
func setupOwner(ctx context.Context, dir, service, cert, fingerprint string, key ed25519.PrivateKey, now time.Time) error {
	return setupOwnerNamed(ctx, dir, service, cert, fingerprint, key, now, "synthetic-setup.json", "synthetic-owner-token")
}

func setupOwnerNamed(ctx context.Context, dir, service, cert, fingerprint string, key ed25519.PrivateKey, now time.Time, setupName, tokenName string) error {
	tenant, issuer, audience := ownerProfile(dir)
	scopes := []string{"ledger.plan", "ledger.apply", "ledger.read:product"}
	if tenant == "garden.architecture" {
		scopes = append(scopes, "ledger.audit-identities:product", "ledger.stage-material:product")
	}
	state, err := loadNamedSetup(dir, setupName)
	if os.IsNotExist(err) {
		var random [12]byte
		if _, err = rand.Read(random[:]); err != nil {
			return err
		}
		suffix := hex.EncodeToString(random[:])
		from, until := now.Add(-time.Minute).UTC(), now.Add(time.Hour).UTC()
		state = setupState{Service: service, CertificateFingerprint: fingerprint, CredentialID: "credential:owner-" + suffix, Expires: until.Unix()}
		for _, permission := range []string{"approve", "execute"} {
			id := "grant:owner-" + permission + "-" + suffix
			grant := map[string]interface{}{"id": id, "subject": "person:owner", "permission": permission, "target_ledger": "product", "effective_from": from, "effective_until": until}
			payload, _ := json.Marshal(map[string]interface{}{"manager_grant": "grant:owner-manager", "action": "create", "grant": grant})
			state.Steps = append(state.Steps, setupStep{ID: id, Endpoint: "/v1/administration/grants", Payload: payload, Expected: map[string]interface{}{"kind": "authority-grant", "subject": "person:owner", "permission": permission, "target_ledger": "product", "status": "active", "effective_from": from.Format(time.RFC3339Nano), "effective_until": until.Format(time.RFC3339Nano)}})
		}
		credential := map[string]interface{}{"id": state.CredentialID, "subject": "owner:local", "participant": "person:owner", "issuer": issuer, "audience": audience, "scopes": scopes, "effective_from": from, "effective_until": until}
		payload, _ := json.Marshal(map[string]interface{}{"manager_grant": "grant:owner-manager", "target_ledger": "product", "action": "issue", "credential": credential})
		state.Steps = append(state.Steps, setupStep{ID: state.CredentialID, Endpoint: "/v1/administration/credentials", Payload: payload, Expected: map[string]interface{}{"kind": "participant-credential", "subject": "owner:local", "participant": "person:owner", "issuer": issuer, "audience": audience, "target_ledger": "product", "status": "active", "effective_from": from.Format(time.RFC3339Nano), "effective_until": until.Format(time.RFC3339Nano), "allowed_scopes": interfaces(scopes)}})
		if err = saveNamedSetup(dir, setupName, state, true); err != nil {
			return fmt.Errorf("setup state could not be preserved")
		}
	} else if err != nil {
		return err
	}
	// A restarted service may use a new loopback port. Its pinned certificate,
	// not the ephemeral address, identifies it for this reconciliation.
	if state.CertificateFingerprint != fingerprint || len(state.Steps) != 3 || state.Expires <= now.Unix() {
		return fmt.Errorf("setup state conflicts or has expired; no change attempted")
	}
	if err = reconcileSetup(ctx, dir, setupName, service, cert, key, now, &state); err != nil {
		return err
	}
	principal := auth.Principal{CredentialID: state.CredentialID, Subject: "owner:local", Participant: "person:owner", Tenant: tenant, Issuer: issuer, Audience: audience, Scopes: scopes, IssuedAt: now.Unix(), ExpiresAt: state.Expires}
	return ensureToken(ctx, dir, tokenName, principal, key, now)
}
