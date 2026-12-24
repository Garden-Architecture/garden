// garden-participant-key creates a participant-held key and signs short-lived
// local proofs. An owner-governed Ledger binding and a separate current grant
// are still required; this command cannot issue or extend either authority.
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
)

const scopedObservationBindingVersion = "garden.scoped-observation.binding.v1"

type binding struct {
	CredentialID   string   `json:"credential_id"`
	Subject        string   `json:"subject"`
	Participant    string   `json:"participant"`
	Tenant         string   `json:"tenant"`
	Issuer         string   `json:"issuer"`
	Audience       string   `json:"audience"`
	Scopes         []string `json:"scopes"`
	EffectiveUntil int64    `json:"effective_until"`
	Algorithm      string   `json:"algorithm"`
	Fingerprint    string   `json:"fingerprint"`
}

type scopedObservationBinding struct {
	Version              string                          `json:"version"`
	Tenant               string                          `json:"tenant"`
	Participant          string                          `json:"participant"`
	Subject              string                          `json:"subject"`
	Issuer               string                          `json:"issuer"`
	Audience             string                          `json:"audience"`
	Purpose              string                          `json:"purpose"`
	Expires              int64                           `json:"expires"`
	Algorithm            string                          `json:"algorithm"`
	Fingerprint          string                          `json:"fingerprint"`
	ParticipantPublicKey string                          `json:"participant_public_key"`
	Product              scopedObservationTargetBinding  `json:"product"`
	Organisation         scopedObservationTargetBinding  `json:"organisation"`
	Decision             *scopedObservationTargetBinding `json:"decision,omitempty"`
}

type scopedObservationTargetBinding struct {
	TargetLedger      string   `json:"target_ledger"`
	CredentialID      string   `json:"credential_id"`
	ConnectionID      string   `json:"connection_id"`
	GrantID           string   `json:"grant_id"`
	Scopes            []string `json:"scopes"`
	TargetResource    string   `json:"target_resource"`
	PolicyVersion     string   `json:"policy_version"`
	Purpose           string   `json:"purpose,omitempty"`
	AllowedResources  []string `json:"allowed_resources,omitempty"`
	AllowedIncrements []string `json:"allowed_increments,omitempty"`
}

func create(path, algorithm string) (string, string, error) {
	if !filepath.IsAbs(path) {
		return "", "", fmt.Errorf("absolute key path required")
	}
	if algorithm == "" {
		algorithm = auth.ParticipantAlgorithmEd25519
	}
	var publicKey, privateKey []byte
	switch algorithm {
	case auth.ParticipantAlgorithmEd25519:
		pub, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return "", "", err
		}
		publicKey, privateKey = []byte(pub), []byte(private)
	case auth.ParticipantAlgorithmMLDSA65:
		private, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return "", "", err
		}
		publicKey, privateKey = private.PublicKey().Bytes(), private.Bytes()
	default:
		return "", "", fmt.Errorf("unsupported participant signature algorithm")
	}
	normalized, err := auth.NormalizeParticipantPublicKey(algorithm, publicKey)
	if err != nil {
		return "", "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", "", fmt.Errorf("key destination unavailable; existing data retained")
	}
	if _, err = f.WriteString(base64.StdEncoding.EncodeToString(privateKey) + "\n"); err != nil {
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
	return base64.StdEncoding.EncodeToString(normalized.PublicKey), normalized.Fingerprint, nil
}
func validateScopedObservationTarget(target scopedObservationTargetBinding, ledger, scope string) error {
	if target.TargetLedger != ledger || target.CredentialID == "" || target.ConnectionID == "" || target.GrantID == "" || target.TargetResource == "" || target.PolicyVersion == "" || len(target.Scopes) != 1 || target.Scopes[0] != scope {
		return fmt.Errorf("invalid participant binding")
	}
	if ledger != "decision" && target.Purpose != "" {
		return fmt.Errorf("invalid participant binding")
	}
	return nil
}

func validateScopedDecisionObservationTarget(target *scopedObservationTargetBinding) error {
	if target == nil {
		return nil
	}
	if validateScopedObservationTarget(*target, "decision", "ledger.observe-decision:decision") != nil || target.Purpose == "" || target.Purpose == "*" || strings.TrimSpace(target.Purpose) != target.Purpose || len(target.Purpose) > 256 || target.TargetResource == "*" || strings.TrimSpace(target.TargetResource) != target.TargetResource || len(target.TargetResource) > 512 || len(target.AllowedResources) != 0 || len(target.AllowedIncrements) != 0 {
		return fmt.Errorf("invalid participant binding")
	}
	return nil
}

func decodeBinding(raw []byte, target string) (binding, error) {
	var probe struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return binding{}, fmt.Errorf("invalid participant binding")
	}
	if probe.Version == "" {
		if target != "" {
			return binding{}, fmt.Errorf("participant binding does not support target")
		}
		var b binding
		d := json.NewDecoder(strings.NewReader(string(raw)))
		d.DisallowUnknownFields()
		if err := d.Decode(&b); err != nil {
			return binding{}, fmt.Errorf("invalid participant binding")
		}
		var extra any
		if d.Decode(&extra) != io.EOF {
			return binding{}, fmt.Errorf("invalid participant binding")
		}
		return b, nil
	}
	if probe.Version != scopedObservationBindingVersion || (target != "product" && target != "organisation" && target != "decision") {
		return binding{}, fmt.Errorf("invalid participant binding")
	}
	var scoped scopedObservationBinding
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if err := d.Decode(&scoped); err != nil {
		return binding{}, fmt.Errorf("invalid participant binding")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return binding{}, fmt.Errorf("invalid participant binding")
	}
	if scoped.Version != scopedObservationBindingVersion || scoped.Tenant == "" || scoped.Participant == "" || scoped.Subject == "" || scoped.Issuer == "" || scoped.Audience == "" || scoped.Purpose == "" || scoped.Expires <= 0 || scoped.Algorithm == "" || scoped.Fingerprint == "" || scoped.ParticipantPublicKey == "" || validateScopedObservationTarget(scoped.Product, "product", "ledger.observe-product:product") != nil || validateScopedObservationTarget(scoped.Organisation, "organisation", "ledger.observe-entity:organisation") != nil || validateScopedDecisionObservationTarget(scoped.Decision) != nil {
		return binding{}, fmt.Errorf("invalid participant binding")
	}
	selected := scoped.Product
	if target == "organisation" {
		selected = scoped.Organisation
	} else if target == "decision" {
		if scoped.Decision == nil {
			return binding{}, fmt.Errorf("invalid participant binding")
		}
		selected = *scoped.Decision
	}
	return binding{CredentialID: selected.CredentialID, Subject: scoped.Subject, Participant: scoped.Participant, Tenant: scoped.Tenant, Issuer: scoped.Issuer, Audience: scoped.Audience, Scopes: selected.Scopes, EffectiveUntil: scoped.Expires, Algorithm: scoped.Algorithm, Fingerprint: scoped.Fingerprint}, nil
}

func proof(keyPath, configPath, challenge string, now time.Time, target ...string) (string, error) {
	if len(target) > 1 {
		return "", fmt.Errorf("invalid participant binding target")
	}
	selectedTarget := ""
	if len(target) == 1 {
		selectedTarget = target[0]
	}
	info, err := os.Lstat(keyPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1024 {
		return "", fmt.Errorf("participant key unavailable")
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return "", fmt.Errorf("participant key unavailable")
	}
	private, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return "", fmt.Errorf("invalid participant key")
	}
	info, err = os.Lstat(configPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 8192 {
		return "", fmt.Errorf("participant binding unavailable")
	}
	raw, err = os.ReadFile(configPath)
	if err != nil {
		return "", fmt.Errorf("participant binding unavailable")
	}
	b, err := decodeBinding(raw, selectedTarget)
	if err != nil {
		return "", err
	}
	challengeBytes, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil || len(challengeBytes) != 32 || base64.RawURLEncoding.EncodeToString(challengeBytes) != challenge {
		return "", fmt.Errorf("invalid participant challenge")
	}
	if b.CredentialID == "" || b.Subject == "" || b.Participant == "" || b.Tenant == "" || b.Issuer == "" || b.Audience == "" || len(b.Scopes) == 0 || b.EffectiveUntil <= now.Unix() || b.Algorithm == "" || b.Fingerprint == "" {
		return "", fmt.Errorf("participant binding expired or incomplete")
	}
	var publicKey []byte
	switch b.Algorithm {
	case auth.ParticipantAlgorithmEd25519:
		if len(private) != ed25519.PrivateKeySize {
			return "", fmt.Errorf("invalid participant key")
		}
		publicKey = ed25519.PrivateKey(private).Public().(ed25519.PublicKey)
	case auth.ParticipantAlgorithmMLDSA65:
		if len(private) != mldsa.PrivateKeySize {
			return "", fmt.Errorf("invalid participant key")
		}
		key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), private)
		if err != nil {
			return "", fmt.Errorf("invalid participant key")
		}
		publicKey = key.PublicKey().Bytes()
	default:
		return "", fmt.Errorf("unsupported participant signature algorithm")
	}
	normalized, err := auth.NormalizeParticipantPublicKey(b.Algorithm, publicKey)
	if err != nil || normalized.Fingerprint != b.Fingerprint {
		return "", fmt.Errorf("participant key does not match binding")
	}
	until := now.Add(4 * time.Minute).Unix()
	if until > b.EffectiveUntil {
		until = b.EffectiveUntil
	}
	return auth.SignParticipantCredential(auth.Principal{CredentialID: b.CredentialID, Subject: b.Subject, Participant: b.Participant, Tenant: b.Tenant, Issuer: b.Issuer, Audience: b.Audience, Scopes: b.Scopes, IssuedAt: now.Unix(), ExpiresAt: until, Challenge: challenge, KeyAlgorithm: b.Algorithm, KeyFingerprint: b.Fingerprint}, b.Algorithm, private)
}
func main() {
	if (len(os.Args) == 3 || len(os.Args) == 4) && os.Args[1] == "init" {
		algorithm := ""
		if len(os.Args) == 4 {
			algorithm = os.Args[3]
		}
		v, fingerprint, e := create(os.Args[2], algorithm)
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		fmt.Println("Participant public key:", v)
		if algorithm == "" {
			algorithm = auth.ParticipantAlgorithmEd25519
		}
		fmt.Println("Participant key algorithm:", algorithm)
		fmt.Println("Participant key fingerprint:", fingerprint)
		return
	}
	if (len(os.Args) == 5 || len(os.Args) == 6) && os.Args[1] == "proof" {
		var v string
		var e error
		if len(os.Args) == 6 {
			v, e = proof(os.Args[2], os.Args[3], os.Args[4], time.Now(), os.Args[5])
		} else {
			v, e = proof(os.Args[2], os.Args[3], os.Args[4], time.Now())
		}
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		fmt.Println(v)
		return
	}
	fmt.Fprintln(os.Stderr, "expected init <absolute-key-path> [Ed25519|ML-DSA-65] or proof <key-path> <binding-file> <challenge> [product|organisation|decision]")
	os.Exit(2)
}
