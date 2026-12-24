// Package auth verifies signed service principals before they reach Garden Gate.
package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type Principal struct {
	// AuthKind records which verifier path authenticated this principal. It is
	// never accepted from a serialized credential and distinguishes issuer-held
	// signatures from participant-held proof keys.
	AuthKind string `json:"-"`
	// AuthPolicy and AuthAlgorithm are populated only by the policy-bound
	// verifier, never accepted from a legacy serialized credential.
	AuthPolicy         string `json:"-"`
	AuthAlgorithm      string `json:"-"`
	AuthProofAlgorithm string `json:"-"`
	// KeyAlgorithm and KeyFingerprint are signed by a participant-held key and
	// bind the proof to an explicitly identified, approved key. They are not
	// accepted as authority or populated for issuer-signed tokens.
	KeyAlgorithm   string   `json:"key_algorithm,omitempty"`
	KeyFingerprint string   `json:"key_fingerprint,omitempty"`
	CredentialID   string   `json:"credential_id,omitempty"`
	Subject        string   `json:"subject"`
	Participant    string   `json:"participant"`
	Tenant         string   `json:"tenant"`
	Issuer         string   `json:"issuer"`
	Audience       string   `json:"audience"`
	Scopes         []string `json:"scopes"`
	IssuedAt       int64    `json:"issued_at"`
	ExpiresAt      int64    `json:"expires_at"`
	Challenge      string   `json:"challenge,omitempty"`
}

const (
	// AuthKindSyntheticHMAC is the legacy shared-secret verifier path.
	AuthKindSyntheticHMAC = "synthetic-hmac"
	// AuthKindIssuer is an issuer-held asymmetric signature over a token.
	AuthKindIssuer = "issuer"
	// AuthKindParticipantKey is a participant-held signature bound to a
	// governed, revocable public-key binding.
	AuthKindParticipantKey = "participant-key"
	// AuthKindOIDC is an OIDC access token, optionally with DPoP.
	AuthKindOIDC = "oidc"
)

type contextKey struct{}

// ErrAuthenticationUnavailable means a trusted authentication dependency
// could not be evaluated; it is distinct from an explicit credential denial.
var ErrAuthenticationUnavailable = errors.New("authentication authority unavailable")

// ErrIdentityBindingDenied identifies an absent, revoked or out-of-scope
// governed identity binding rather than a transport or storage failure.
var ErrIdentityBindingDenied = errors.New("identity binding denied")

func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(contextKey{}).(Principal)
	return p, ok
}

// RequestAuthenticator lets a trusted composition supply a request-aware
// verifier. Proof-of-possession protocols need method and URI as well as the
// token; merely adapting the existing token-only function would lose those.
// An implementation must establish the verified principal in this package's
// private context before an API handler can invoke Gate.
type RequestAuthenticator interface {
	AuthenticateRequest(*http.Request, string) (context.Context, error)
}

type Verifier struct {
	Key              []byte
	PublicKey        ed25519.PublicKey
	Issuer, Audience string
	Now              func() time.Time
	CheckCredential  func(context.Context, Principal, time.Time) error
	// ParticipantKey resolves an owner-governed, revocable public key binding.
	// The claimed principal is untrusted until signature verification succeeds.
	ParticipantKey func(context.Context, Principal, time.Time) (ParticipantKey, error)
	// ParticipantPolicy resolves the current governed participant-signature
	// algorithm policy. Participant-key authentication fails closed when this
	// resolver is absent or unavailable.
	ParticipantPolicy     func(context.Context, Principal, time.Time) (AlgorithmPolicy, error)
	ParticipantChallenges *Challenges
}

// AuthenticateRequest preserves the legacy synthetic Bearer behavior. It is
// not OAuth, DPoP, or a general-purpose standards verifier.
func (v Verifier) AuthenticateRequest(r *http.Request, scope string) (context.Context, error) {
	if r == nil {
		return nil, errors.New("authentication unavailable")
	}
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return nil, errors.New("invalid credential")
	}
	return v.Authenticate(r.Context(), strings.TrimPrefix(header, "Bearer "), scope)
}

// Authenticate accepts a bounded HMAC-signed principal. The private context key
// prevents a caller from manufacturing a verified principal using context.WithValue.
func (v Verifier) Authenticate(ctx context.Context, token, scope string) (context.Context, error) {
	if v.Issuer == "" || v.Audience == "" || v.Now == nil || len(token) > 16384 || (len(v.PublicKey) > 0 && (len(v.PublicKey) != ed25519.PublicKeySize || len(v.Key) != 0)) || (len(v.PublicKey) == 0 && len(v.Key) < 32) {
		return nil, errors.New("authentication unavailable")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, errors.New("invalid credential")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid credential")
	}
	hmacVerified := false
	if len(v.PublicKey) == 0 {
		mac := hmac.New(sha256.New, v.Key)
		mac.Write([]byte(parts[0]))
		if !hmac.Equal(sig, mac.Sum(nil)) {
			return nil, errors.New("invalid credential")
		}
		hmacVerified = true
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid credential")
	}
	var p Principal
	if err = json.Unmarshal(data, &p); err != nil {
		return nil, errors.New("invalid credential")
	}
	if hmacVerified {
		p.AuthKind = AuthKindSyntheticHMAC
	}
	participantSigned := false
	if len(v.PublicKey) > 0 {
		if ed25519.Verify(v.PublicKey, []byte(parts[0]), sig) {
			// An issuer signature is not a participant-held proof. Clear any
			// participant key metadata so downstream policy checks cannot
			// misclassify the credential.
			p.AuthKind = AuthKindIssuer
			p.AuthAlgorithm = "Ed25519"
			p.KeyAlgorithm = ""
			p.KeyFingerprint = ""
		} else {
			if v.ParticipantKey == nil || v.ParticipantPolicy == nil || v.ParticipantChallenges == nil || p.ExpiresAt <= p.IssuedAt || p.ExpiresAt-p.IssuedAt > int64((5*time.Minute)/time.Second) || p.KeyAlgorithm == "" || p.KeyFingerprint == "" {
				return nil, errors.New("invalid credential")
			}
			now := v.Now()
			policy, e := v.ParticipantPolicy(ctx, p, now)
			if e != nil {
				return nil, fmt.Errorf("%w: participant signature policy", ErrAuthenticationUnavailable)
			}
			if e = policy.CheckParticipantAlgorithm(p.KeyAlgorithm, now); e != nil {
				return nil, errors.New("invalid credential")
			}
			key, e := v.ParticipantKey(ctx, p, now)
			if e != nil || key.Algorithm != p.KeyAlgorithm || key.Fingerprint != p.KeyFingerprint || VerifyParticipantSignature(key.Algorithm, key.PublicKey, []byte(parts[0]), sig) != nil {
				return nil, errors.New("invalid credential")
			}
			p.AuthPolicy = policy.Version
			p.AuthAlgorithm = p.KeyAlgorithm
			p.AuthKind = AuthKindParticipantKey
			participantSigned = true
		}
	}
	now := v.Now().Unix()
	if p.Subject == "" || p.Participant == "" || p.Tenant == "" || p.Issuer != v.Issuer || p.Audience != v.Audience || p.ExpiresAt <= now || p.IssuedAt > now || p.ExpiresAt <= p.IssuedAt {
		return nil, errors.New("invalid credential")
	}
	allowed := false
	for _, s := range p.Scopes {
		if s == scope {
			allowed = true
		}
	}
	if !allowed {
		return nil, errors.New("scope denied")
	}
	if v.CheckCredential != nil {
		if err := v.CheckCredential(ctx, p, v.Now()); err != nil {
			return nil, errors.New("credential unavailable or revoked")
		}
	}
	if participantSigned && v.ParticipantChallenges.Consume(p.Challenge) != nil {
		return nil, errors.New("participant proof replayed or expired")
	}
	return context.WithValue(ctx, contextKey{}, p), nil
}

// SignEd25519 creates a participant credential using an issuer-held private key.
// Issuance authority and credential revocation remain separate governance concerns.
func SignEd25519(p Principal, private ed25519.PrivateKey) (string, error) {
	if len(private) != ed25519.PrivateKeySize {
		return "", errors.New("invalid issuer key")
	}
	data, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(data)
	signature := ed25519.Sign(private, []byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}
