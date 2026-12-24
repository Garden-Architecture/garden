package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
)

type organisationJournal struct {
	Service     string                            `json:"service"`
	Fingerprint string                            `json:"fingerprint"`
	Request     governance.OrganisationOnboarding `json:"request"`
	Signature   string                            `json:"signature"`
}

func writeExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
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
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// ownerOrganisationOnboarding never repeats an attempted mutation. Its
// exclusive journal and pre-dispatch marker survive interruptions. An existing
// attempted request is inspected only; unknown is not treated as non-effect.
func ownerOrganisationOnboarding(ctx context.Context, dir, service, cert, fingerprint string, input io.Reader, key ed25519.PrivateKey, now time.Time) (string, *domain.Operation, error) {
	if !localService(service) || len(key) != ed25519.PrivateKeySize {
		return "", nil, fmt.Errorf("invalid onboarding service")
	}
	certificate, err := os.ReadFile(cert)
	if err != nil || len(certificate) > 65536 {
		return "", nil, fmt.Errorf("service certificate unavailable")
	}
	block, rest := pem.Decode(certificate)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return "", nil, fmt.Errorf("invalid service certificate")
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", nil, fmt.Errorf("invalid service certificate")
	}
	digest := sha256.Sum256(parsed.Raw)
	if hex.EncodeToString(digest[:]) != fingerprint {
		return "", nil, fmt.Errorf("service certificate fingerprint mismatch")
	}
	data, err := io.ReadAll(io.LimitReader(input, 8193))
	if err != nil || len(data) > 8192 {
		return "", nil, fmt.Errorf("invalid onboarding input")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var request governance.OrganisationOnboarding
	if decoder.Decode(&request) != nil {
		return "", nil, fmt.Errorf("invalid onboarding input")
	}
	var extra interface{}
	if decoder.Decode(&extra) != io.EOF {
		return "", nil, fmt.Errorf("invalid onboarding input")
	}
	path := filepath.Join(dir, "organisation-onboarding.v1.json")
	marker := path + ".attempted"
	var journal organisationJournal
	info, statErr := os.Lstat(path)
	if os.IsNotExist(statErr) {
		signature, e := signOrganisationOnboarding(dir, bytes.NewReader(data), now)
		if e != nil {
			return "", nil, e
		}
		journal = organisationJournal{Service: service, Fingerprint: fingerprint, Request: request, Signature: signature}
		encoded, e := json.Marshal(journal)
		if e != nil {
			return "", nil, e
		}
		if e = writeExclusive(path, encoded); e != nil {
			return "", nil, fmt.Errorf("onboarding journal unavailable; preserve state: %w", e)
		}
	} else {
		if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return "", nil, fmt.Errorf("unsafe onboarding journal")
		}
		encoded, e := os.ReadFile(path)
		if e != nil || len(encoded) > 16384 || json.Unmarshal(encoded, &journal) != nil {
			return "", nil, fmt.Errorf("onboarding journal unavailable; preserve state")
		}
		want, _ := json.Marshal(request)
		saved, _ := json.Marshal(journal.Request)
		if journal.Fingerprint != fingerprint || !bytes.Equal(want, saved) {
			return "", nil, fmt.Errorf("different onboarding attempt already exists; preserve state")
		}
	}
	tenant, issuer, audience := ownerProfile(dir)
	payload, err := json.Marshal(map[string]interface{}{"request": journal.Request, "signature": journal.Signature})
	if err != nil {
		return "", nil, err
	}
	admin := func(endpoint string) ([]byte, error) {
		envelope, e := json.Marshal(adminCallRequest{Service: service, CertificateFile: cert, Endpoint: endpoint, Tenant: tenant, Issuer: issuer, Audience: audience, Subject: "owner:local", Participant: "person:owner", Payload: payload})
		if e != nil {
			return nil, e
		}
		return callAdmin(ctx, key, bytes.NewReader(envelope), now)
	}
	markerInfo, markerErr := os.Lstat(marker)
	if markerErr == nil {
		if !markerInfo.Mode().IsRegular() || markerInfo.Mode().Perm() != 0600 {
			return "", nil, fmt.Errorf("unsafe onboarding marker")
		}
		content, e := os.ReadFile(marker)
		if e != nil || strings.TrimSpace(string(content)) != request.RequestID {
			return "", nil, fmt.Errorf("onboarding marker mismatch")
		}
		result, e := admin("/v1/administration/organisation-onboarding?mode=inspect")
		if e != nil {
			return "", nil, fmt.Errorf("onboarding outcome unavailable; do not resubmit: %w", e)
		}
		var response struct {
			State     string            `json:"state"`
			Operation *domain.Operation `json:"operation"`
		}
		if json.Unmarshal(result, &response) != nil {
			return "", nil, fmt.Errorf("invalid onboarding outcome")
		}
		if response.State == "committed" && response.Operation != nil {
			return response.State, response.Operation, nil
		}
		if response.State == "unknown" {
			return "unknown", nil, nil
		}
		return "", nil, fmt.Errorf("invalid onboarding outcome")
	}
	if !os.IsNotExist(markerErr) {
		return "", nil, fmt.Errorf("onboarding marker unavailable")
	}
	// A different address is permitted only for inspection of a previously
	// dispatched request. An undispatched journal remains bound to the original
	// endpoint; a matching certificate alone must not redirect its execution.
	if journal.Service != service {
		return "", nil, fmt.Errorf("onboarding service changed before dispatch; preserve journal")
	}
	if !now.Before(request.RequestExpires) {
		return "", nil, fmt.Errorf("request expired before dispatch; preserve journal")
	}
	if err = writeExclusive(marker, []byte(request.RequestID+"\n")); err != nil {
		return "", nil, fmt.Errorf("onboarding marker unavailable; do not resubmit: %w", err)
	}
	result, err := admin("/v1/administration/organisation-onboarding")
	if err != nil {
		return "", nil, fmt.Errorf("onboarding outcome uncertain; inspect the same request: %w", err)
	}
	var op domain.Operation
	if json.Unmarshal(result, &op) != nil || op.ID == "" || len(op.Changes) != 1 || op.Changes[0].Payload["node_id"] != request.ManagerGrant {
		return "", nil, fmt.Errorf("onboarding receipt invalid; inspect the same request")
	}
	return "committed", &op, nil
}
