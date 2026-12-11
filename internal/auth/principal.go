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
	"net/http"
	"strings"
	"time"
)

type Principal struct {
	CredentialID string   `json:"credential_id,omitempty"`
	Subject      string   `json:"subject"`
	Participant  string   `json:"participant"`
	Tenant       string   `json:"tenant"`
	Issuer       string   `json:"issuer"`
	Audience     string   `json:"audience"`
	Scopes       []string `json:"scopes"`
	IssuedAt     int64    `json:"issued_at"`
	ExpiresAt    int64    `json:"expires_at"`
	Challenge    string   `json:"challenge,omitempty"`
}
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
	ParticipantKey        func(context.Context, Principal, time.Time) (ed25519.PublicKey, error)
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
	if v.Issuer == "" || v.Audience == "" || v.Now == nil || len(token) > 8192 || (len(v.PublicKey) > 0 && (len(v.PublicKey) != ed25519.PublicKeySize || len(v.Key) != 0)) || (len(v.PublicKey) == 0 && len(v.Key) < 32) {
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
	if len(v.PublicKey) == 0 {
		mac := hmac.New(sha256.New, v.Key)
		mac.Write([]byte(parts[0]))
		if !hmac.Equal(sig, mac.Sum(nil)) {
			return nil, errors.New("invalid credential")
		}
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid credential")
	}
	var p Principal
	if err = json.Unmarshal(data, &p); err != nil {
		return nil, errors.New("invalid credential")
	}
	participantSigned := false
	if len(v.PublicKey) > 0 && !ed25519.Verify(v.PublicKey, []byte(parts[0]), sig) {
		if v.ParticipantKey == nil || v.ParticipantChallenges == nil || p.ExpiresAt <= p.IssuedAt || p.ExpiresAt-p.IssuedAt > int64((5*time.Minute)/time.Second) {
			return nil, errors.New("invalid credential")
		}
		key, e := v.ParticipantKey(ctx, p, v.Now())
		if e != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, []byte(parts[0]), sig) {
			return nil, errors.New("invalid credential")
		}
		participantSigned = true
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
