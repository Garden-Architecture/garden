package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"time"

	"garden.local/architecture/internal/domain"
)

var recoveryParticipantID = regexp.MustCompile(`^recovery-[0-9a-f]{24}$`)

// A recovery rehearsal must not replace the source Garden's current owner
// participant state. Each retained synthetic recovery has separate records.
func recoveryParticipant(ctx context.Context, dir, service, cert, fingerprint, id string, key ed25519.PrivateKey, now time.Time) (string, string, error) {
	if !recoveryParticipantID.MatchString(id) {
		return "", "", fmt.Errorf("invalid synthetic recovery identity")
	}
	suffix := strings.TrimPrefix(id, "recovery-")
	name := "synthetic-recovery-participant-" + suffix + ".json"
	token := "synthetic-participant-token-" + suffix
	seed, err := loadSeed(dir)
	if err != nil || seed.CertificateFingerprint == "" || fingerprint == seed.CertificateFingerprint {
		return "", "", fmt.Errorf("confirmed source Product evidence unavailable")
	}
	grant, err := setupParticipantWithSeedFingerprint(ctx, dir, service, cert, fingerprint, seed.CertificateFingerprint, key, now, name, token)
	if err != nil {
		return "", "", err
	}
	return grant, token, nil
}

// recoveryRetryAfterFoundation404 preserves the ambiguous first local state.
// It creates a separately identified attempt only when the original target is
// demonstrably the pinned foundation-only service and never accepted grants.
func recoveryRetryAfterFoundation404(ctx context.Context, dir, service, cert, fingerprint, id, attempt string, key ed25519.PrivateKey, now time.Time) (string, string, error) {
	if !recoveryParticipantID.MatchString(id) || !regexp.MustCompile(`^attempt-[0-9a-f]{24}$`).MatchString(attempt) {
		return "", "", fmt.Errorf("invalid recovery attempt identity")
	}
	suffix := strings.TrimPrefix(id, "recovery-")
	old, err := loadNamedSetup(dir, "synthetic-recovery-participant-"+suffix+".json")
	if err != nil || old.CertificateFingerprint != fingerprint || old.Service == service || len(old.Steps) != 2 || !old.Steps[0].Attempted || old.Steps[0].Confirmed || old.Steps[0].Endpoint != "/v1/administration/grants" || old.Steps[1].Attempted {
		return "", "", fmt.Errorf("prior recovery attempt requires manual reconciliation")
	}
	if err = verifyFoundationOnly(ctx, old.Service, cert); err != nil {
		return "", "", err
	}
	seed, err := loadSeed(dir)
	if err != nil || seed.CertificateFingerprint == "" || seed.CertificateFingerprint == fingerprint {
		return "", "", fmt.Errorf("confirmed source Product evidence unavailable")
	}
	a := strings.TrimPrefix(attempt, "attempt-")
	name := "synthetic-recovery-participant-" + suffix + "-attempt-" + a + ".json"
	token := "synthetic-participant-token-" + a
	grant, err := setupParticipantWithSeedFingerprint(ctx, dir, service, cert, fingerprint, seed.CertificateFingerprint, key, now, name, token)
	if err != nil {
		return "", "", err
	}
	return grant, token, nil
}

func verifyFoundationOnly(ctx context.Context, service, cert string) error {
	if !localService(service) {
		return fmt.Errorf("prior service unavailable")
	}
	transport, err := pinnedTransport(cert)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("redirect refused") }}
	for _, probe := range []struct {
		path   string
		status int
	}{{"/v1/administration/foundation", http.StatusUnauthorized}, {"/v1/administration/grants", http.StatusNotFound}} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, service+probe.path, strings.NewReader("{}"))
		if err != nil {
			return err
		}
		response, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("prior foundation identity unavailable")
		}
		response.Body.Close()
		if response.StatusCode != probe.status {
			return fmt.Errorf("prior foundation identity could not be confirmed")
		}
	}
	return nil
}

// renewRecoveredAttempt reauthorizes only the recovered synthetic participant.
// Both the previous credential and its grant have expired, so an owner must
// create a fresh bounded grant as well as a fresh credential. Prior state is
// never replaced; retries reconcile the same new identities.
func renewRecoveredAttempt(ctx context.Context, dir, service, cert, fingerprint, id, attempt string, key ed25519.PrivateKey, now time.Time) (string, string, error) {
	if !recoveryParticipantID.MatchString(id) || !regexp.MustCompile(`^attempt-[0-9a-f]{24}$`).MatchString(attempt) {
		return "", "", fmt.Errorf("invalid recovery attempt identity")
	}
	suffix := strings.TrimPrefix(id, "recovery-")
	a := strings.TrimPrefix(attempt, "attempt-")
	oldName := "synthetic-recovery-participant-" + suffix + "-attempt-" + a + ".json"
	old, err := loadNamedSetup(dir, oldName)
	if err != nil || old.CertificateFingerprint != fingerprint || len(old.Steps) != 2 || old.Expires > now.Unix() || old.CredentialID == "" {
		return "", "", fmt.Errorf("expired recovery participant state unavailable")
	}
	for _, step := range old.Steps {
		if !step.Attempted || !step.Confirmed || step.ID == "" {
			return "", "", fmt.Errorf("previous recovery authority is uncertain")
		}
		request := adminCallRequest{Service: service, CertificateFile: cert, Endpoint: "/v1/administration/authority", Tenant: "garden.synthetic", Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Subject: "owner:local", Participant: "person:owner", ManagerGrant: "grant:owner-manager", RecordID: step.ID}
		data, _ := json.Marshal(request)
		result, e := callAdmin(ctx, key, bytes.NewReader(data), now)
		if e != nil {
			return "", "", fmt.Errorf("previous recovery authority cannot be verified")
		}
		var node domain.Node
		if json.Unmarshal(result, &node) != nil || node.ID != step.ID {
			return "", "", fmt.Errorf("previous recovery authority conflicts")
		}
		for field, value := range step.Expected {
			if !reflect.DeepEqual(node.Meta[field], value) {
				return "", "", fmt.Errorf("previous recovery authority conflicts")
			}
		}
	}
	seed, err := loadSeed(dir)
	if err != nil || seed.CertificateFingerprint == "" || seed.CertificateFingerprint == fingerprint {
		return "", "", fmt.Errorf("confirmed source Product evidence unavailable")
	}
	digest := sha256.Sum256([]byte(old.CredentialID))
	next := hex.EncodeToString(digest[:12])
	name := "synthetic-recovery-participant-" + suffix + "-renewal-" + next + ".json"
	token := "synthetic-participant-token-" + next
	grant, err := setupParticipantWithSeedFingerprint(ctx, dir, service, cert, fingerprint, seed.CertificateFingerprint, key, now, name, token)
	if err != nil {
		return "", "", err
	}
	return grant, token, nil
}
