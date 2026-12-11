// garden-participant-key creates a participant-held key and signs short-lived
// local proofs. An owner-governed Ledger binding and a separate current grant
// are still required; this command cannot issue or extend either authority.
package main

import (
	"crypto/ed25519"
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

type binding struct {
	CredentialID   string   `json:"credential_id"`
	Subject        string   `json:"subject"`
	Participant    string   `json:"participant"`
	Tenant         string   `json:"tenant"`
	Issuer         string   `json:"issuer"`
	Audience       string   `json:"audience"`
	Scopes         []string `json:"scopes"`
	EffectiveUntil int64    `json:"effective_until"`
}

func create(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("absolute key path required")
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", fmt.Errorf("key destination unavailable; existing data retained")
	}
	if _, err = f.WriteString(base64.StdEncoding.EncodeToString(private) + "\n"); err != nil {
		f.Close()
		return "", err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}
func proof(keyPath, configPath, challenge string, now time.Time) (string, error) {
	info, err := os.Lstat(keyPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1024 {
		return "", fmt.Errorf("participant key unavailable")
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return "", fmt.Errorf("participant key unavailable")
	}
	private, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(private) != ed25519.PrivateKeySize {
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
	var b binding
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if err = d.Decode(&b); err != nil {
		return "", fmt.Errorf("invalid participant binding")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return "", fmt.Errorf("invalid participant binding")
	}
	challengeBytes, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil || len(challengeBytes) != 32 || base64.RawURLEncoding.EncodeToString(challengeBytes) != challenge {
		return "", fmt.Errorf("invalid participant challenge")
	}
	if b.CredentialID == "" || b.Subject == "" || b.Participant == "" || b.Tenant == "" || b.Issuer == "" || b.Audience == "" || len(b.Scopes) == 0 || b.EffectiveUntil <= now.Unix() {
		return "", fmt.Errorf("participant binding expired or incomplete")
	}
	until := now.Add(4 * time.Minute).Unix()
	if until > b.EffectiveUntil {
		until = b.EffectiveUntil
	}
	return auth.SignEd25519(auth.Principal{CredentialID: b.CredentialID, Subject: b.Subject, Participant: b.Participant, Tenant: b.Tenant, Issuer: b.Issuer, Audience: b.Audience, Scopes: b.Scopes, IssuedAt: now.Unix(), ExpiresAt: until, Challenge: challenge}, ed25519.PrivateKey(private))
}
func main() {
	if len(os.Args) == 3 && os.Args[1] == "init" {
		v, e := create(os.Args[2])
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		fmt.Println("Participant public key:", v)
		return
	}
	if len(os.Args) == 5 && os.Args[1] == "proof" {
		v, e := proof(os.Args[2], os.Args[3], os.Args[4], time.Now())
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		fmt.Println(v)
		return
	}
	fmt.Fprintln(os.Stderr, "expected init <absolute-key-path> or proof <key-path> <binding-file> <challenge>")
	os.Exit(2)
}
