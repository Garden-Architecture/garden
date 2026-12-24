package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/localgarden"
)

func runOrganisationObserver(args []string) error {
	return runOrganisationParticipant(args, false, false)
}

func runOrganisationPlanner(args []string) error {
	return runOrganisationParticipant(args, true, false)
}

func runOrganisationExecutor(args []string) error {
	return runOrganisationParticipant(args, false, true)
}

func runOrganisationParticipant(args []string, planning, execution bool) error {
	if len(args) != 10 {
		return fmt.Errorf("observer requires service, certificate, certificate SHA-256, public key, public key SHA-256, Organisation manager, attempt ID and participant account")
	}
	profile, ok := strings.CutPrefix(os.Getenv("GARDEN_LOCAL_PROFILE"), "named:")
	if !ok {
		return fmt.Errorf("named Garden profile required")
	}
	named, err := localgarden.Named(profile)
	if err != nil {
		return err
	}
	home, err := ownerHome()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, named.OwnerDirectory)
	if !accountName.MatchString(args[9]) || args[9] == "garden-owner" || args[9] == "garden-service" || args[9] == "root" {
		return fmt.Errorf("invalid observer recipient")
	}
	if _, err = user.Lookup(args[9]); err != nil {
		return fmt.Errorf("observer recipient unavailable")
	}
	shared, err := os.Lstat("/Users/Shared")
	if err != nil || !shared.IsDir() || shared.Mode()&os.ModeSticky == 0 {
		return fmt.Errorf("shared directory unavailable")
	}
	certificate, err := os.ReadFile(args[3])
	if err != nil || len(certificate) > 65536 {
		return fmt.Errorf("service certificate unavailable")
	}
	block, rest := pem.Decode(certificate)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return fmt.Errorf("invalid service certificate")
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("invalid service certificate")
	}
	digest := sha256.Sum256(parsed.Raw)
	if fmt.Sprintf("%x", digest) != args[4] {
		return fmt.Errorf("service certificate fingerprint mismatch")
	}
	info, err := os.Lstat(args[5])
	if err != nil || !info.Mode().IsRegular() || info.Size() > 256 {
		return fmt.Errorf("participant public key unavailable")
	}
	data, err := os.ReadFile(args[5])
	if err != nil {
		return fmt.Errorf("participant public key unavailable")
	}
	public, err := pinnedParticipantKey(data, args[6])
	if err != nil {
		return err
	}
	key, err := readKey(dir)
	if err != nil {
		return err
	}
	noticeKind := "observer"
	if planning {
		noticeKind = "planner"
	}
	if execution {
		noticeKind = "executor"
	}
	notice := filepath.Join("/Users/Shared", "garden-named-"+profile+"-organisation-"+noticeKind)
	if _, e := os.Lstat(notice); e == nil || !os.IsNotExist(e) {
		return fmt.Errorf("observer notice already exists or is unavailable; preserve it for review")
	}
	state, err := setupOrganisationParticipant(context.Background(), dir, args[2], args[3], args[4], public, args[7], args[8], key, time.Now(), planning, execution)
	if err != nil {
		return err
	}
	path, err := shareRecoveryBinding(dir, "/Users/Shared", args[9], state.TokenFile, grantMacRead)
	if err != nil {
		return err
	}
	contents, err := json.Marshal(map[string]interface{}{"tenant": named.Tenant, "binding": path, "product_observe_grant": state.Steps[0].ID, "organisation_observe_grant": state.Steps[1].ID, "expires": state.Expires})
	if err != nil {
		return err
	}
	if err = writeExclusive(notice, contents); err != nil {
		return fmt.Errorf("observer notice unavailable; existing state retained: %w", err)
	}
	if err = grantMacRead(notice, args[9]); err != nil {
		return fmt.Errorf("observer notice sharing failed; preserve %s", notice)
	}
	fmt.Println("Organisation observer binding:", path)
	fmt.Println("Observer notice:", notice)
	fmt.Println("Product-wide observe grant:", state.Steps[0].ID)
	fmt.Println("Organisation-wide observe grant:", state.Steps[1].ID)
	fmt.Println("Credential expires (UTC):", time.Unix(state.Expires, 0).UTC().Format(time.RFC3339))
	return nil
}

// setupOrganisationObserver records two Ledger-wide observe grants and one
// read-only Organisation credential. It never grants mutation authority. The
// caller supplies an explicit attempt identity so interruption cannot cause a
// second set of effects. The participant retains its own private key.
func setupOrganisationObserver(ctx context.Context, dir, service, cert, fingerprint, public, manager, attempt string, key ed25519.PrivateKey, now time.Time) (setupState, error) {
	return setupOrganisationParticipant(ctx, dir, service, cert, fingerprint, public, manager, attempt, key, now, false, false)
}

func setupOrganisationParticipant(ctx context.Context, dir, service, cert, fingerprint, public, manager, attempt string, key ed25519.PrivateKey, now time.Time, planning, execution bool) (setupState, error) {
	var empty setupState
	if !regexp.MustCompile(`^[0-9a-f]{24}$`).MatchString(attempt) || !regexp.MustCompile(`^grant:[A-Za-z0-9:_-]{1,190}$`).MatchString(manager) || !localService(service) {
		return empty, fmt.Errorf("invalid observer enrollment")
	}
	raw, err := base64.StdEncoding.DecodeString(public)
	if err != nil || len(raw) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(raw) != public {
		return empty, fmt.Errorf("invalid participant public key")
	}
	normalized, err := auth.NormalizeParticipantPublicKey(auth.ParticipantAlgorithmEd25519, raw)
	if err != nil {
		return empty, fmt.Errorf("invalid participant public key")
	}
	tenant, issuer, audience := ownerProfile(dir)
	if tenant == "" {
		return empty, fmt.Errorf("Garden identity unavailable")
	}
	kind := "observer"
	if planning {
		kind = "planner"
	}
	if execution {
		kind = "executor"
	}
	name := "organisation-" + kind + "-" + attempt + ".json"
	bindingName := "organisation-binding-" + attempt + ".json"
	state, err := loadNamedSetup(dir, name)
	if os.IsNotExist(err) {
		days := 7
		if planning {
			days = 1
		}
		from, until := participantValidity(tenant, now, days)
		if execution {
			from = now.Add(-time.Minute).UTC()
			until = now.Add(15 * time.Minute).UTC()
		}
		participant := "software:development-participant"
		scopes := []string{"ledger.read:organisation"}
		if planning {
			scopes = append(scopes, "ledger.plan")
		}
		if execution {
			scopes = append(scopes, "ledger.apply")
		}
		state = setupState{Service: service, CertificateFingerprint: fingerprint, CredentialID: "credential:org-" + kind + "-" + attempt, TokenFile: bindingName, Expires: until.Unix()}
		for _, spec := range []struct{ ledger, manager string }{{"product", "grant:owner-manager"}, {"organisation", manager}} {
			id := "grant:observe-" + spec.ledger + "-" + attempt
			if planning || execution {
				id = "grant:" + kind + "-observe-" + spec.ledger + "-" + attempt
			}
			grant := map[string]interface{}{"id": id, "subject": participant, "permission": "observe", "target_ledger": spec.ledger, "effective_from": from, "effective_until": until}
			payload, _ := json.Marshal(map[string]interface{}{"manager_grant": spec.manager, "action": "create", "grant": grant})
			state.Steps = append(state.Steps, setupStep{ID: id, Endpoint: "/v1/administration/grants", ManagerGrant: spec.manager, Payload: payload, Expected: map[string]interface{}{"kind": "authority-grant", "subject": participant, "permission": "observe", "target_ledger": spec.ledger, "status": "active", "effective_from": from.Format(time.RFC3339Nano), "effective_until": until.Format(time.RFC3339Nano)}})
		}
		credential := map[string]interface{}{"id": state.CredentialID, "subject": "software:local-participant", "participant": participant, "issuer": issuer, "audience": audience, "scopes": scopes, "effective_from": from, "effective_until": until, "participant_public_key": public, "participant_key_algorithm": normalized.Algorithm, "participant_key_fingerprint": normalized.Fingerprint}
		payload, _ := json.Marshal(map[string]interface{}{"manager_grant": manager, "target_ledger": "organisation", "action": "issue", "credential": credential})
		state.Steps = append(state.Steps, setupStep{ID: state.CredentialID, Endpoint: "/v1/administration/credentials", ManagerGrant: manager, Payload: payload, Expected: map[string]interface{}{"kind": "participant-credential", "subject": "software:local-participant", "participant": participant, "issuer": issuer, "audience": audience, "target_ledger": "organisation", "status": "active", "effective_from": from.Format(time.RFC3339Nano), "effective_until": until.Format(time.RFC3339Nano), "allowed_scopes": interfaces(scopes), "participant_public_key": public, "participant_key_algorithm": normalized.Algorithm, "participant_key_fingerprint": normalized.Fingerprint}})
		if err = saveNamedSetup(dir, name, state, true); err != nil {
			return empty, err
		}
	} else if err != nil {
		return empty, err
	}
	if state.CertificateFingerprint != fingerprint || len(state.Steps) != 3 || state.TokenFile != bindingName || state.Steps[1].ManagerGrant != manager || state.Steps[2].ManagerGrant != manager || state.Steps[2].Expected["participant_public_key"] != public || state.Steps[2].Expected["participant_key_algorithm"] != normalized.Algorithm || state.Steps[2].Expected["participant_key_fingerprint"] != normalized.Fingerprint {
		return empty, fmt.Errorf("observer enrollment conflicts or expired")
	}
	if state.Expires <= now.Unix() {
		if err = reconcileSetupMode(ctx, dir, name, service, cert, key, now, &state, false); err != nil {
			return empty, err
		}
		return empty, fmt.Errorf("observer enrollment expired; attempted effects inspected and retained; no new effects dispatched")
	}
	if err = reconcileSetup(ctx, dir, name, service, cert, key, now, &state); err != nil {
		return empty, err
	}
	binding := map[string]interface{}{"credential_id": state.CredentialID, "subject": "software:local-participant", "participant": "software:development-participant", "tenant": tenant, "issuer": issuer, "audience": audience, "scopes": state.Steps[2].Expected["allowed_scopes"], "effective_until": state.Expires, "algorithm": normalized.Algorithm, "fingerprint": normalized.Fingerprint}
	data, err := json.Marshal(binding)
	if err != nil {
		return empty, err
	}
	path := filepath.Join(dir, bindingName)
	if err = writeExclusive(path, data); os.IsExist(err) {
		info, e := os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return empty, fmt.Errorf("observer binding unavailable")
		}
		existing, e := os.ReadFile(path)
		if e != nil || string(existing) != string(data) {
			return empty, fmt.Errorf("observer binding conflicts")
		}
	} else if err != nil {
		return empty, err
	}
	return state, nil
}
