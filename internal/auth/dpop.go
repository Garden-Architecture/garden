package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"garden.local/architecture/internal/replayguard"

	"github.com/go-jose/go-jose/v4"
)

const (
	maxDPoPProofSize = 16 << 10
	maxDPoPProofAge  = time.Minute
	dpopClockSkew    = 30 * time.Second
	maxMemoryReplays = 100000
)

var (
	// ErrDPoPReplay is returned when a proof identifier has already been used.
	ErrDPoPReplay = replayguard.ErrReplay
)

// DPoPReplayStore atomically reserves a proof identifier until it can no longer
// be used. Implementations must share state across every process that accepts
// proofs for the same authority. Any error fails closed.
type DPoPReplayStore interface {
	ClaimDPoPProof(context.Context, string, time.Time, time.Time) error
}

// DPoPNonceSource provides server nonce challenges and validates returned
// values. Supplying one makes a matching nonce mandatory on every proof.
type DPoPNonceSource interface {
	IssueDPoPNonce(context.Context, time.Time) (string, error)
	ValidateDPoPNonce(context.Context, string, time.Time) error
}

// DPoPNonceRequiredError asks an HTTP boundary to return a fresh challenge.
type DPoPNonceRequiredError struct {
	Nonce string
}

func (e *DPoPNonceRequiredError) Error() string { return "DPoP nonce required" }

// MemoryDPoPReplayStore is suitable only for one process or an isolated test.
// It fails closed at its bounded capacity and loses replay history on restart.
type MemoryDPoPReplayStore struct {
	mu      sync.Mutex
	expires map[string]time.Time
}

func NewMemoryDPoPReplayStore() *MemoryDPoPReplayStore {
	return &MemoryDPoPReplayStore{expires: make(map[string]time.Time)}
}

func (s *MemoryDPoPReplayStore) ClaimDPoPProof(_ context.Context, proofID string, now, expires time.Time) error {
	if s == nil || proofID == "" || !expires.After(now) {
		return errors.New("DPoP replay store unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, until := range s.expires {
		if !until.After(now) {
			delete(s.expires, key)
		}
	}
	if _, exists := s.expires[proofID]; exists {
		return ErrDPoPReplay
	}
	if len(s.expires) >= maxMemoryReplays {
		return errors.New("DPoP replay store capacity reached")
	}
	s.expires[proofID] = expires
	return nil
}

// HMACDPoPNonceSource issues short-lived, stateless nonce challenges. Rotating
// the key invalidates outstanding challenges; it does not replace replay state.
type HMACDPoPNonceSource struct {
	key []byte
	ttl time.Duration
}

func NewHMACDPoPNonceSource(key []byte, ttl time.Duration) (*HMACDPoPNonceSource, error) {
	if len(key) < 32 || ttl < 10*time.Second || ttl > 10*time.Minute {
		return nil, errors.New("invalid DPoP nonce configuration")
	}
	return &HMACDPoPNonceSource{key: append([]byte(nil), key...), ttl: ttl}, nil
}

func (s *HMACDPoPNonceSource) IssueDPoPNonce(_ context.Context, at time.Time) (string, error) {
	if s == nil || len(s.key) < 32 {
		return "", errors.New("DPoP nonce source unavailable")
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	payload := make([]byte, 24)
	copy(payload[:16], raw)
	binary.BigEndian.PutUint64(payload[16:], uint64(at.UTC().Add(s.ttl).Unix()))
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(append(payload, mac.Sum(nil)...)), nil
}

func (s *HMACDPoPNonceSource) ValidateDPoPNonce(_ context.Context, nonce string, at time.Time) error {
	if s == nil || len(s.key) < 32 || len(nonce) > 256 {
		return errors.New("invalid DPoP nonce")
	}
	raw, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil || len(raw) != 24+sha256.Size {
		return errors.New("invalid DPoP nonce")
	}
	payload, signature := raw[:24], raw[24:]
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write(payload)
	if subtle.ConstantTimeCompare(signature, mac.Sum(nil)) != 1 {
		return errors.New("invalid DPoP nonce")
	}
	expires := time.Unix(int64(binary.BigEndian.Uint64(payload[16:])), 0).UTC()
	now := at.UTC().Truncate(time.Second)
	if !expires.After(now) || expires.After(now.Add(s.ttl+dpopClockSkew)) {
		return errors.New("expired DPoP nonce")
	}
	return nil
}

type dpopProofVerifier struct {
	replay DPoPReplayStore
	nonces DPoPNonceSource
}

func newDPoPProofVerifier(replay DPoPReplayStore, nonces DPoPNonceSource) (*dpopProofVerifier, error) {
	if replay == nil {
		return nil, errors.New("DPoP replay store required")
	}
	return &dpopProofVerifier{replay: replay, nonces: nonces}, nil
}

// VerifyDPoPTokenRequest verifies a proof at an OAuth token endpoint and
// returns the bound public-key thumbprint. The caller must use a replay store
// shared by all token-endpoint instances; a memory store is synthetic only.
func VerifyDPoPTokenRequest(ctx context.Context, r *http.Request, replay DPoPReplayStore, now time.Time) (string, error) {
	v, err := newDPoPProofVerifier(replay, nil)
	if err != nil {
		return "", err
	}
	return v.verify(ctx, r, "", "", now, true, nil)
}

func (v *dpopProofVerifier) Verify(ctx context.Context, r *http.Request, accessToken, confirmedJKT string, now time.Time) error {
	_, err := v.verify(ctx, r, accessToken, confirmedJKT, now, false, nil)
	return err
}

func (v *dpopProofVerifier) VerifyPolicy(ctx context.Context, r *http.Request, accessToken, confirmedJKT string, now time.Time, policy AlgorithmPolicy) (string, error) {
	if len(policy.ProofAlgorithms) == 0 {
		return "", errors.New("DPoP algorithm policy required")
	}
	allowed := make([]jose.SignatureAlgorithm, 0, len(policy.ProofAlgorithms))
	for _, algorithm := range policy.ProofAlgorithms {
		if policy.CheckProofAlgorithm(algorithm, now) != nil {
			return "", errors.New("invalid DPoP algorithm policy")
		}
		switch algorithm {
		case "ES256":
			allowed = append(allowed, jose.ES256)
		case "ML-DSA-65":
			allowed = append(allowed, jose.MLDSA65)
		default:
			return "", errors.New("unsupported DPoP algorithm")
		}
	}
	if _, err := v.verify(ctx, r, accessToken, confirmedJKT, now, false, allowed); err != nil {
		return "", err
	}
	parts := strings.Split(r.Header.Get("DPoP"), ".")
	if len(parts) != 3 {
		return "", errors.New("invalid DPoP proof")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	var header struct {
		Algorithm string `json:"alg"`
	}
	if err != nil || json.Unmarshal(raw, &header) != nil || policy.CheckProofAlgorithm(header.Algorithm, now) != nil {
		return "", errors.New("DPoP policy denied")
	}
	return header.Algorithm, nil
}

func (v *dpopProofVerifier) verify(ctx context.Context, r *http.Request, accessToken, confirmedJKT string, now time.Time, tokenEndpoint bool, allowed []jose.SignatureAlgorithm) (string, error) {
	if v == nil || v.replay == nil || r == nil || now.IsZero() || (!tokenEndpoint && (accessToken == "" || confirmedJKT == "")) {
		return "", errors.New("DPoP verification unavailable")
	}
	if _, err := decodeDPoPThumbprint(confirmedJKT); !tokenEndpoint && err != nil {
		return "", errors.New("invalid DPoP-bound credential")
	}
	values := r.Header.Values("DPoP")
	if len(values) != 1 || values[0] == "" || len(values[0]) > maxDPoPProofSize || strings.ContainsAny(values[0], " \t\r\n") {
		return "", errors.New("invalid DPoP proof")
	}
	if allowed == nil {
		allowed = []jose.SignatureAlgorithm{
			jose.ES256, jose.ES384, jose.ES512,
			jose.PS256, jose.PS384, jose.PS512,
			jose.RS256, jose.RS384, jose.RS512,
			jose.EdDSA,
		}
	}
	proof, err := jose.ParseSignedCompact(values[0], allowed)
	if err != nil || len(proof.Signatures) != 1 {
		return "", errors.New("invalid DPoP proof")
	}
	header := proof.Signatures[0].Header
	typ, _ := header.ExtraHeaders[jose.HeaderType].(string)
	if !strings.EqualFold(typ, "dpop+jwt") || header.JSONWebKey == nil || !header.JSONWebKey.IsPublic() || !validDPoPJWK(header.JSONWebKey) {
		return "", errors.New("invalid DPoP proof")
	}
	if header.JSONWebKey.Use != "" && header.JSONWebKey.Use != "sig" {
		return "", errors.New("invalid DPoP proof")
	}
	if header.JSONWebKey.Algorithm != "" && header.JSONWebKey.Algorithm != header.Algorithm {
		return "", errors.New("invalid DPoP proof")
	}
	payload, err := proof.Verify(header.JSONWebKey.Key)
	if err != nil {
		return "", errors.New("invalid DPoP proof")
	}
	var claims struct {
		JTI   string `json:"jti"`
		HTM   string `json:"htm"`
		HTU   string `json:"htu"`
		IAT   int64  `json:"iat"`
		ATH   string `json:"ath"`
		Nonce string `json:"nonce"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.JTI == "" || len(claims.JTI) > 256 || claims.HTM == "" || len(claims.HTM) > 16 || claims.IAT <= 0 {
		return "", errors.New("invalid DPoP proof")
	}
	issued := time.Unix(claims.IAT, 0).UTC()
	current := now.UTC()
	if issued.After(current.Add(dpopClockSkew)) || current.Sub(issued) > maxDPoPProofAge {
		return "", errors.New("stale DPoP proof")
	}
	if claims.HTM != r.Method {
		return "", errors.New("DPoP method mismatch")
	}
	requestURI, err := normalizedDPoPURI(r)
	if err != nil || claims.HTU == "" {
		return "", errors.New("DPoP URI unavailable")
	}
	proofURI, err := normalizeDPoPURI(claims.HTU)
	if err != nil || proofURI != requestURI {
		return "", errors.New("DPoP URI mismatch")
	}
	if !tokenEndpoint {
		tokenDigest := sha256.Sum256([]byte(accessToken))
		expectedATH := base64.RawURLEncoding.EncodeToString(tokenDigest[:])
		if subtle.ConstantTimeCompare([]byte(claims.ATH), []byte(expectedATH)) != 1 {
			return "", errors.New("DPoP access-token hash mismatch")
		}
	}
	thumbprint, err := header.JSONWebKey.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", errors.New("invalid DPoP proof key")
	}
	actualJKT := base64.RawURLEncoding.EncodeToString(thumbprint)
	if !tokenEndpoint && subtle.ConstantTimeCompare([]byte(actualJKT), []byte(confirmedJKT)) != 1 {
		return "", errors.New("DPoP key mismatch")
	}
	if v.nonces != nil {
		if claims.Nonce == "" || v.nonces.ValidateDPoPNonce(ctx, claims.Nonce, current) != nil {
			challenge, challengeErr := v.nonces.IssueDPoPNonce(ctx, current)
			if challengeErr != nil || challenge == "" {
				return "", fmt.Errorf("%w: DPoP nonce", ErrAuthenticationUnavailable)
			}
			return "", &DPoPNonceRequiredError{Nonce: challenge}
		}
	}
	proofID := sha256.Sum256([]byte(actualJKT + "\x00" + claims.JTI))
	if err = v.replay.ClaimDPoPProof(ctx, hex.EncodeToString(proofID[:]), current, issued.Add(maxDPoPProofAge)); err != nil {
		if errors.Is(err, ErrDPoPReplay) {
			return "", errors.New("DPoP proof replay")
		}
		return "", fmt.Errorf("%w: DPoP replay protection", ErrAuthenticationUnavailable)
	}
	return actualJKT, nil
}

func validDPoPJWK(key *jose.JSONWebKey) bool {
	if key == nil || key.Key == nil || !key.IsPublic() {
		return false
	}
	switch public := key.Key.(type) {
	case *rsa.PublicKey:
		return public.N != nil && public.N.BitLen() >= 2048 && public.E >= 3
	case *ecdsa.PublicKey:
		return public.Curve != nil && public.X != nil && public.Y != nil && public.Curve.IsOnCurve(public.X, public.Y)
	case ed25519.PublicKey:
		return len(public) == ed25519.PublicKeySize
	case *mldsa.PublicKey:
		return public != nil && public.Parameters() == mldsa.MLDSA65()
	default:
		return false
	}
}

func decodeDPoPThumbprint(value string) ([]byte, error) {
	if len(value) != 43 || strings.ContainsAny(value, " \t\r\n") {
		return nil, errors.New("invalid DPoP thumbprint")
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != sha256.Size {
		return nil, errors.New("invalid DPoP thumbprint")
	}
	return raw, nil
}

func normalizedDPoPURI(r *http.Request) (string, error) {
	if r == nil || r.URL == nil {
		return "", errors.New("request URI unavailable")
	}
	scheme := r.URL.Scheme
	if scheme == "" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	host := r.URL.Host
	if host == "" {
		host = r.Host
	}
	raw := url.URL{Scheme: scheme, Host: host, Path: r.URL.Path, RawPath: r.URL.RawPath}
	return normalizeDPoPURI(raw.String())
}

func normalizeDPoPURI(raw string) (string, error) {
	if raw == "" || len(raw) > 4096 {
		return "", errors.New("invalid DPoP URI")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" {
		return "", errors.New("invalid DPoP URI")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("invalid DPoP URI scheme")
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" || strings.ContainsAny(host, " \t\r\n") {
		return "", errors.New("invalid DPoP URI host")
	}
	port := parsed.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	authority := host
	if port != "" {
		authority = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	escapedPath := parsed.EscapedPath()
	if escapedPath == "" {
		escapedPath = "/"
	}
	cleanEscaped := path.Clean(escapedPath)
	if cleanEscaped == "." {
		cleanEscaped = "/"
	}
	if strings.HasSuffix(escapedPath, "/") && cleanEscaped != "/" {
		cleanEscaped += "/"
	}
	cleanPath, err := url.PathUnescape(cleanEscaped)
	if err != nil {
		return "", errors.New("invalid DPoP URI path")
	}
	normalized := url.URL{Scheme: scheme, Host: authority, Path: cleanPath, RawPath: cleanEscaped}
	return normalized.String(), nil
}
