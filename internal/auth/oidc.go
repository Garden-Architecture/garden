package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// ExternalIdentity is the durable Garden binding resolved from a verified
// issuer-qualified subject. Token claims never supply these values directly.
type ExternalIdentity struct {
	BindingID      string
	Participant    string
	Tenant         string
	AllowedScopes  []string
	EffectiveFrom  time.Time
	EffectiveUntil time.Time
}

// ExternalIdentityResolver reads the current People Ledger binding. It must
// return an error when the binding is missing, revoked, ambiguous or unusable.
type ExternalIdentityResolver func(context.Context, string, string, time.Time) (ExternalIdentity, error)

// AlgorithmPolicyResolver resolves current governed policy for this issuer.
// Returning an error must not be interpreted as permission or a fallback.
type AlgorithmPolicyResolver func(context.Context, string, time.Time) (AlgorithmPolicy, error)

// OIDCAccessTokenAuthenticator verifies RFC 9068-style JWT access tokens with
// issuer discovery and a rotating JWKS. Opaque access tokens require a separate
// introspection adapter; OIDC ID tokens are deliberately rejected here.
type OIDCAccessTokenAuthenticator struct {
	issuer   string
	audience string
	verifier *oidc.IDTokenVerifier
	resolve  ExternalIdentityResolver
	now      func() time.Time
	dpop     *dpopProofVerifier
	policy   AlgorithmPolicyResolver
}

// NewOIDCAccessTokenAuthenticator discovers the configured issuer and prepares
// a verifier. Discovery and key retrieval use a bounded HTTP client.
func NewOIDCAccessTokenAuthenticator(ctx context.Context, issuer, audience string, resolve ExternalIdentityResolver, now func() time.Time) (*OIDCAccessTokenAuthenticator, error) {
	return newOIDCAccessTokenAuthenticator(ctx, issuer, audience, resolve, now, nil)
}

// NewPolicyOIDCAccessTokenAuthenticator requires an explicit current policy.
// It is opt-in until its composition and governed policy source are reviewed.
func NewPolicyOIDCAccessTokenAuthenticator(ctx context.Context, issuer, audience string, resolve ExternalIdentityResolver, policy AlgorithmPolicyResolver, now func() time.Time) (*OIDCAccessTokenAuthenticator, error) {
	if policy == nil {
		return nil, errors.New("authentication algorithm policy required")
	}
	return newOIDCAccessTokenAuthenticator(ctx, issuer, audience, resolve, now, policy)
}

// NewDPoPAccessTokenAuthenticator requires RFC 9449 sender-constrained access
// tokens. The replay store must be shared by every process accepting proofs for
// the same authority. A nonce source is optional; when supplied, every proof
// must carry a valid nonce and failures request a fresh challenge.
func NewDPoPAccessTokenAuthenticator(ctx context.Context, issuer, audience string, resolve ExternalIdentityResolver, replay DPoPReplayStore, nonces DPoPNonceSource, now func() time.Time) (*OIDCAccessTokenAuthenticator, error) {
	authenticator, err := newOIDCAccessTokenAuthenticator(ctx, issuer, audience, resolve, now, nil)
	if err != nil {
		return nil, err
	}
	dpop, err := newDPoPProofVerifier(replay, nonces)
	if err != nil {
		return nil, err
	}
	authenticator.dpop = dpop
	return authenticator, nil
}

// NewPolicyDPoPAccessTokenAuthenticator requires an explicit proof policy and
// the same shared replay protection as the existing DPoP path.
func NewPolicyDPoPAccessTokenAuthenticator(ctx context.Context, issuer, audience string, resolve ExternalIdentityResolver, policy AlgorithmPolicyResolver, replay DPoPReplayStore, nonces DPoPNonceSource, now func() time.Time) (*OIDCAccessTokenAuthenticator, error) {
	if policy == nil {
		return nil, errors.New("authentication algorithm policy required")
	}
	a, err := newOIDCAccessTokenAuthenticator(ctx, issuer, audience, resolve, now, policy)
	if err != nil {
		return nil, err
	}
	a.dpop, err = newDPoPProofVerifier(replay, nonces)
	if err != nil {
		return nil, err
	}
	return a, nil
}

func newOIDCAccessTokenAuthenticator(ctx context.Context, issuer, audience string, resolve ExternalIdentityResolver, now func() time.Time, policy AlgorithmPolicyResolver) (*OIDCAccessTokenAuthenticator, error) {
	if ctx == nil || issuer == "" || audience == "" || resolve == nil || now == nil {
		return nil, errors.New("OIDC authentication unavailable")
	}
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return nil, errors.New("invalid OIDC issuer")
	}
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname())) {
		return nil, errors.New("OIDC issuer must use HTTPS")
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: oidcTransport{base: http.DefaultTransport},
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= 3 || (request.URL.Scheme != "https" && !(request.URL.Scheme == "http" && isLoopbackHost(request.URL.Hostname()))) {
				return errors.New("OIDC discovery redirect denied")
			}
			return nil
		},
	}
	discoveryContext := oidc.ClientContext(ctx, client)
	provider, err := oidc.NewProvider(discoveryContext, issuer)
	if err != nil {
		return nil, errors.New("OIDC issuer unavailable")
	}
	// The remote key set uses this context for refresh requests. The client
	// timeout remains the bound on those requests after discovery.
	keyContext := oidc.ClientContext(context.Background(), client)
	algorithms := []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
	if policy != nil {
		algorithms = []string{"ES256", "ML-DSA-65"}
	}
	verifier := provider.VerifierContext(keyContext, &oidc.Config{
		ClientID:             audience,
		SupportedSigningAlgs: algorithms,
		Now:                  now,
	})
	return &OIDCAccessTokenAuthenticator{issuer: issuer, audience: audience, verifier: verifier, resolve: resolve, now: now, policy: policy}, nil
}

// Discovery can advertise a JWKS endpoint at a different origin. Enforce the
// transport policy on every request, not just redirects and the issuer URL.
type oidcTransport struct{ base http.RoundTripper }

func (t oidcTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r == nil || r.URL == nil || r.URL.User != nil || r.URL.Host == "" ||
		(r.URL.Scheme != "https" && !(r.URL.Scheme == "http" && isLoopbackHost(r.URL.Hostname()))) {
		return nil, errors.New("OIDC transport requires HTTPS")
	}
	return t.base.RoundTrip(r)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (a *OIDCAccessTokenAuthenticator) AuthenticateRequest(r *http.Request, scope string) (context.Context, error) {
	if a == nil || a.verifier == nil || r == nil || a.resolve == nil || a.now == nil || scope == "" {
		return nil, errors.New("authentication unavailable")
	}
	authorization := r.Header.Values("Authorization")
	if len(authorization) != 1 {
		return nil, errors.New("invalid credential")
	}
	scheme := "Bearer "
	if a.dpop != nil {
		scheme = "DPoP "
	}
	if !strings.HasPrefix(authorization[0], scheme) {
		return nil, errors.New("invalid credential")
	}
	token := strings.TrimPrefix(authorization[0], scheme)
	if token == "" || len(token) > 16384 || strings.ContainsAny(token, " \t\r\n") {
		return nil, errors.New("invalid credential")
	}
	if err := requireAccessTokenType(token); err != nil {
		return nil, err
	}
	verified, err := a.verifier.Verify(r.Context(), token)
	if err != nil || verified.Subject == "" || verified.IssuedAt.IsZero() || verified.Expiry.IsZero() {
		return nil, errors.New("invalid credential")
	}
	now := a.now()
	var verifiedPolicy, verifiedAlgorithm, verifiedProofAlgorithm string
	var resolvedPolicy AlgorithmPolicy
	if a.policy != nil {
		// The JOSE header belongs to the exact token whose signature was just
		// verified. Never derive permission from the header or issuer metadata.
		parts := strings.Split(token, ".")
		raw, err := base64.RawURLEncoding.DecodeString(parts[0])
		var header struct {
			Algorithm string `json:"alg"`
		}
		if err != nil || json.Unmarshal(raw, &header) != nil {
			return nil, errors.New("invalid credential")
		}
		policy, err := a.policy(r.Context(), verified.Issuer, now)
		if err != nil {
			return nil, fmt.Errorf("%w: authentication policy", ErrAuthenticationUnavailable)
		}
		if err := policy.CheckTokenAlgorithm(header.Algorithm, now); err != nil {
			return nil, errors.New("authentication policy denied")
		}
		verifiedPolicy, verifiedAlgorithm = policy.Version, header.Algorithm
		resolvedPolicy = policy
	}
	var claims struct {
		Scope     string          `json:"scope"`
		Scp       []string        `json:"scp"`
		Cnf       json.RawMessage `json:"cnf"`
		NotBefore *json.Number    `json:"nbf"`
	}
	if err = verified.Claims(&claims); err != nil {
		return nil, errors.New("invalid credential")
	}
	if a.dpop == nil && len(claims.Cnf) != 0 {
		return nil, errors.New("sender-constrained credential requires DPoP")
	}
	var confirmation struct {
		JKT string `json:"jkt"`
	}
	if a.dpop != nil {
		if len(claims.Cnf) == 0 || json.Unmarshal(claims.Cnf, &confirmation) != nil || confirmation.JKT == "" {
			return nil, errors.New("DPoP-bound credential required")
		}
	}
	tokenScopes, err := normalizeScopes(claims.Scope, claims.Scp)
	if err != nil || !containsScope(tokenScopes, scope) {
		return nil, errors.New("scope denied")
	}
	// go-oidc permits five minutes of nbf leeway for ID-token providers.
	// Access to a Ledger must not begin before the token's stated validity.
	if claims.NotBefore != nil {
		nbf, err := claims.NotBefore.Float64()
		if err != nil || nbf > float64(now.UnixNano())/float64(time.Second) {
			return nil, errors.New("credential not yet valid")
		}
	}
	if verified.IssuedAt.After(now.Add(30*time.Second)) || !verified.Expiry.After(now) || !verified.Expiry.After(verified.IssuedAt) {
		return nil, errors.New("invalid credential")
	}
	binding, err := a.resolve(r.Context(), verified.Issuer, verified.Subject, now)
	if err != nil {
		if errors.Is(err, ErrIdentityBindingDenied) {
			return nil, ErrIdentityBindingDenied
		}
		return nil, fmt.Errorf("%w: identity binding", ErrAuthenticationUnavailable)
	}
	if binding.BindingID == "" || binding.Participant == "" || binding.Tenant == "" || binding.EffectiveFrom.IsZero() || binding.EffectiveUntil.IsZero() || !binding.EffectiveUntil.After(binding.EffectiveFrom) {
		return nil, fmt.Errorf("%w: invalid identity binding", ErrAuthenticationUnavailable)
	}
	if now.Before(binding.EffectiveFrom) || !now.Before(binding.EffectiveUntil) || verified.IssuedAt.Before(binding.EffectiveFrom) || verified.Expiry.After(binding.EffectiveUntil) {
		return nil, errors.New("identity binding outside its validity period")
	}
	allowed, err := normalizeScopes("", binding.AllowedScopes)
	if err != nil || !containsScope(allowed, scope) {
		return nil, errors.New("scope denied")
	}
	permitted := intersectScopes(tokenScopes, allowed)
	if a.dpop != nil {
		if a.policy != nil {
			verifiedProofAlgorithm, err = a.dpop.VerifyPolicy(r.Context(), r, token, confirmation.JKT, now, resolvedPolicy)
		} else {
			err = a.dpop.Verify(r.Context(), r, token, confirmation.JKT, now)
		}
		if err != nil {
			return nil, err
		}
	}
	principal := Principal{
		AuthKind:           AuthKindOIDC,
		AuthProofAlgorithm: verifiedProofAlgorithm,
		AuthPolicy:         verifiedPolicy,
		AuthAlgorithm:      verifiedAlgorithm,
		CredentialID:       binding.BindingID,
		Subject:            verified.Subject,
		Participant:        binding.Participant,
		Tenant:             binding.Tenant,
		Issuer:             verified.Issuer,
		Audience:           a.audience,
		Scopes:             permitted,
		IssuedAt:           verified.IssuedAt.Unix(),
		ExpiresAt:          verified.Expiry.Unix(),
	}
	return context.WithValue(r.Context(), contextKey{}, principal), nil
}

func requireAccessTokenType(token string) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(parts[0]) > 4096 {
		return errors.New("invalid credential")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("invalid credential")
	}
	var header struct {
		Type      string `json:"typ"`
		Algorithm string `json:"alg"`
	}
	if json.Unmarshal(raw, &header) != nil || header.Algorithm == "" || strings.EqualFold(header.Algorithm, "none") {
		return errors.New("invalid credential")
	}
	if !strings.EqualFold(header.Type, "at+jwt") && !strings.EqualFold(header.Type, "application/at+jwt") {
		return errors.New("access token type required")
	}
	return nil
}

func normalizeScopes(raw string, extra []string) ([]string, error) {
	values := strings.Fields(raw)
	values = append(values, extra...)
	if len(values) == 0 || len(values) > 64 {
		return nil, errors.New("scope unavailable")
	}
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, scope := range values {
		if scope == "" || len(scope) > 200 || strings.ContainsAny(scope, " \t\r\n") || seen[scope] {
			return nil, errors.New("invalid scope")
		}
		seen[scope] = true
		result = append(result, scope)
	}
	return result, nil
}

func containsScope(scopes []string, wanted string) bool {
	for _, scope := range scopes {
		if scope == wanted {
			return true
		}
	}
	return false
}

func intersectScopes(left, right []string) []string {
	allowed := map[string]bool{}
	for _, scope := range right {
		allowed[scope] = true
	}
	result := []string{}
	for _, scope := range left {
		if allowed[scope] {
			result = append(result, scope)
		}
	}
	sort.Strings(result)
	return result
}
