package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/governance"
)

// signOrganisationOnboarding signs an owner-supplied exact request; it never
// creates a Ledger effect, grant or Decision. The owner account holds the key.
func signOrganisationOnboarding(dir string, input io.Reader, now time.Time) (string, error) {
	body, err := io.ReadAll(io.LimitReader(input, 8193))
	if err != nil || len(body) > 8192 {
		return "", fmt.Errorf("invalid onboarding request")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	var request governance.OrganisationOnboarding
	if err = d.Decode(&request); err != nil {
		return "", fmt.Errorf("invalid onboarding request")
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF {
		return "", fmt.Errorf("invalid onboarding request")
	}
	tenant, _, _ := ownerProfile(dir)
	if tenant == "" || request.Tenant != tenant || request.Version != "1" || request.PeopleLedger != "people" || request.Owner != "person:owner" || request.Target != "organisation" || !strings.HasPrefix(request.ManagerGrant, "grant:") || len(request.ManagerGrant) <= len("grant:") || len(request.ManagerGrant) > 200 || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(request.RequestID) || request.IssuedAt.After(now) || request.IssuedAt.Before(now.Add(-15*time.Minute)) || !now.Before(request.RequestExpires) || request.RequestExpires.After(request.IssuedAt.Add(15*time.Minute)) || !request.ManagerExpires.After(now) || request.ManagerExpires.After(now.Add(30*24*time.Hour)) {
		return "", fmt.Errorf("onboarding scope or validity conflicts")
	}
	key, err := readKey(dir)
	if err != nil {
		return "", err
	}
	message, err := governance.OrganisationOnboardingMessage(request)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, message)), nil
}

// signOrganisationCredential signs only a short-lived owner credential for
// the configured Organisation Ledger. People governance must separately issue
// and retain the matching credential and applicable action grants.
func signOrganisationCredential(dir string, input io.Reader, now time.Time) (string, error) {
	body, err := io.ReadAll(io.LimitReader(input, 8193))
	if err != nil || len(body) > 8192 {
		return "", fmt.Errorf("invalid Organisation credential")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	var p auth.Principal
	if err = d.Decode(&p); err != nil {
		return "", fmt.Errorf("invalid Organisation credential")
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF {
		return "", fmt.Errorf("invalid Organisation credential")
	}
	tenant, issuer, audience := ownerProfile(dir)
	if tenant == "" || p.Tenant != tenant || p.Issuer != issuer || p.Audience != audience || p.Subject != "owner:local" || p.Participant != "person:owner" || p.CredentialID == "" || p.Challenge != "" || p.IssuedAt > now.Unix() || p.IssuedAt < now.Add(-5*time.Minute).Unix() || p.ExpiresAt <= now.Unix() || p.ExpiresAt > now.Add(15*time.Minute).Unix() || len(p.Scopes) == 0 {
		return "", fmt.Errorf("Organisation credential scope conflicts")
	}
	seen := map[string]bool{}
	for _, scope := range p.Scopes {
		if seen[scope] || (scope != "ledger.plan" && scope != "ledger.apply" && scope != "ledger.read:organisation") {
			return "", fmt.Errorf("Organisation credential scope conflicts")
		}
		seen[scope] = true
	}
	key, err := readKey(dir)
	if err != nil {
		return "", err
	}
	return auth.SignEd25519(p, key)
}
