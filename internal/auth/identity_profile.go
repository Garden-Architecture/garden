package auth

import (
	"errors"
	"strings"
)

// IdentityProfile describes an issuer-specific, governed token profile. It is
// selected by trusted composition, never by an unverified incoming claim.
type IdentityProfile struct {
	Issuer string
	Kind   string
}

// VerifiedIdentityClaims must be supplied only after signature, issuer,
// audience, lifetime and access-token validation. It conveys no authority.
type VerifiedIdentityClaims struct {
	Subject         string
	ClientID        string
	AuthorizedParty string
}

// QualifiedExternalIdentity separates human and software namespaces even if
// an issuer assigns both the same literal subject. Subject is not a Garden
// participant identifier; People must resolve the complete tuple.
type QualifiedExternalIdentity struct {
	Issuer   string
	Kind     string
	Subject  string
	ClientID string
}

func (p IdentityProfile) Resolve(verifiedIssuer string, c VerifiedIdentityClaims) (QualifiedExternalIdentity, error) {
	invalid := func(s string) bool { return s == "" || strings.TrimSpace(s) != s || strings.ContainsAny(s, "\x00\r\n") }
	if invalid(p.Issuer) || p.Issuer != verifiedIssuer || invalid(c.Subject) || (p.Kind != "human" && p.Kind != "software") {
		return QualifiedExternalIdentity{}, errors.New("identity profile denied")
	}
	if c.ClientID != "" && invalid(c.ClientID) || c.AuthorizedParty != "" && invalid(c.AuthorizedParty) {
		return QualifiedExternalIdentity{}, errors.New("identity profile denied")
	}
	if p.Kind == "software" && (invalid(c.ClientID) || (c.AuthorizedParty != "" && c.AuthorizedParty != c.ClientID)) {
		return QualifiedExternalIdentity{}, errors.New("software identity profile denied")
	}
	result := QualifiedExternalIdentity{Issuer: verifiedIssuer, Kind: p.Kind, Subject: c.Subject}
	if p.Kind == "software" {
		result.ClientID = c.ClientID
	}
	return result, nil
}
