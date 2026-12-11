// garden-oidc-reference is a deliberately small synthetic OIDC/OAuth fixture.
// It exists to exercise the Garden verifier and governed identity bindings; it
// is not a production identity provider and is not a Garden runtime dependency.
package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"garden.local/architecture/internal/auth"
)

const (
	profileName       = "synthetic"
	accessTokenType   = "at+jwt"
	idTokenType       = "JWT"
	maxRequestBody    = 64 << 10
	authorizationCode = 2 * time.Minute
	maxTokenLifetime  = 15 * time.Minute
)

type credentialClient struct {
	id            string
	secret        string
	subject       string
	allowedScopes []string
	public        bool
	redirectURIs  []string
}

type authorization struct {
	subject     string
	clientID    string
	redirectURI string
	scopes      []string
	challenge   string
	nonce       string
	expires     time.Time
}

type provider struct {
	issuer       string
	audience     string
	key          *rsa.PrivateKey
	kid          string
	now          func() time.Time
	tokenTTL     time.Duration
	humanUser    string
	humanPass    string
	humanSubject string
	humanClient  credentialClient
	software     credentialClient
	service      credentialClient

	mu          sync.Mutex
	codes       map[string]authorization
	proofReplay auth.DPoPReplayStore
}

func main() {
	generateKey := flag.String("generate-key", "", "write a new RSA signing key to this path and exit")
	keyMode := flag.String("key-mode", "0600", "file mode for -generate-key (0600 or 0644)")
	healthURL := flag.String("healthcheck", "", "check this HTTP health endpoint and exit")
	flag.Parse()
	if *generateKey != "" || *healthURL != "" {
		var err error
		if *generateKey != "" {
			mode, parseErr := strconv.ParseUint(*keyMode, 8, 32)
			if parseErr != nil || (mode != 0600 && mode != 0644) {
				err = errors.New("key mode must be 0600 or 0644")
			} else {
				err = writeSigningKeyMode(*generateKey, os.FileMode(mode))
			}
		} else {
			err = checkHealth(*healthURL)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "garden-oidc-reference:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "garden-oidc-reference:", err)
		os.Exit(1)
	}
}

func run() error {
	if os.Getenv("GARDEN_OIDC_REFERENCE_PROFILE") != profileName {
		return errors.New("only the synthetic reference profile is supported")
	}
	required := func(name string) (string, error) {
		value := os.Getenv(name)
		if value == "" {
			return "", fmt.Errorf("missing %s", name)
		}
		return value, nil
	}
	issuer, err := required("GARDEN_OIDC_ISSUER")
	if err != nil {
		return err
	}
	parsedIssuer, err := url.Parse(issuer)
	if err != nil || parsedIssuer.Host == "" || parsedIssuer.User != nil || parsedIssuer.RawQuery != "" || parsedIssuer.Fragment != "" {
		return errors.New("invalid GARDEN_OIDC_ISSUER")
	}
	certPath, tlsKeyPath := os.Getenv("GARDEN_OIDC_TLS_CERT_FILE"), os.Getenv("GARDEN_OIDC_TLS_KEY_FILE")
	if err := validateReferenceTransport(parsedIssuer.Scheme, certPath, tlsKeyPath); err != nil {
		return err
	}
	audience, err := required("GARDEN_OIDC_AUDIENCE")
	if err != nil {
		return err
	}
	keyPath, err := required("GARDEN_OIDC_KEY_FILE")
	if err != nil {
		return err
	}
	humanUser, err := required("GARDEN_OIDC_HUMAN_USERNAME")
	if err != nil {
		return err
	}
	humanPass, err := required("GARDEN_OIDC_HUMAN_PASSWORD")
	if err != nil {
		return err
	}
	humanSubject, err := required("GARDEN_OIDC_HUMAN_SUBJECT")
	if err != nil {
		return err
	}
	humanClientID, err := required("GARDEN_OIDC_HUMAN_CLIENT_ID")
	if err != nil {
		return err
	}
	humanRedirect, err := required("GARDEN_OIDC_HUMAN_REDIRECT_URI")
	if err != nil {
		return err
	}
	humanScopes, err := scopesFromEnv("GARDEN_OIDC_HUMAN_SCOPES")
	if err != nil {
		return err
	}
	softwareID, err := required("GARDEN_OIDC_SOFTWARE_CLIENT_ID")
	if err != nil {
		return err
	}
	softwareSecret, err := required("GARDEN_OIDC_SOFTWARE_CLIENT_SECRET")
	if err != nil {
		return err
	}
	softwareSubject, err := required("GARDEN_OIDC_SOFTWARE_SUBJECT")
	if err != nil {
		return err
	}
	softwareScopes, err := scopesFromEnv("GARDEN_OIDC_SOFTWARE_SCOPES")
	if err != nil {
		return err
	}
	serviceID, err := required("GARDEN_OIDC_SERVICE_CLIENT_ID")
	if err != nil {
		return err
	}
	serviceSecret, err := required("GARDEN_OIDC_SERVICE_CLIENT_SECRET")
	if err != nil {
		return err
	}
	serviceSubject, err := required("GARDEN_OIDC_SERVICE_SUBJECT")
	if err != nil {
		return err
	}
	serviceScopes, err := scopesFromEnv("GARDEN_OIDC_SERVICE_SCOPES")
	if err != nil {
		return err
	}
	key, err := loadSigningKey(keyPath)
	if err != nil {
		return err
	}
	address := os.Getenv("GARDEN_OIDC_BIND")
	if address == "" {
		address = "127.0.0.1:8080"
	}
	p := &provider{
		issuer:       issuer,
		audience:     audience,
		key:          key,
		kid:          signingKeyID(&key.PublicKey),
		now:          time.Now,
		tokenTTL:     5 * time.Minute,
		humanUser:    humanUser,
		humanPass:    humanPass,
		humanSubject: humanSubject,
		humanClient:  credentialClient{id: humanClientID, allowedScopes: humanScopes, public: true, redirectURIs: []string{humanRedirect}},
		software:     credentialClient{id: softwareID, secret: softwareSecret, subject: softwareSubject, allowedScopes: softwareScopes},
		service:      credentialClient{id: serviceID, secret: serviceSecret, subject: serviceSubject, allowedScopes: serviceScopes},
		codes:        make(map[string]authorization),
	}
	server := &http.Server{Addr: address, Handler: p.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() {
		if certPath != "" {
			done <- server.ListenAndServeTLS(certPath, tlsKeyPath)
		} else {
			done <- server.ListenAndServe()
		}
	}()
	fmt.Printf("listening %s\n", address)
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// The reference remains synthetic. TLS exists to test authenticated hosted
// compositions; it is not an operational identity-provider implementation.
func validateReferenceTransport(scheme, cert, key string) error {
	if scheme == "http" && cert == "" && key == "" {
		return nil
	}
	if scheme == "https" && cert != "" && key != "" {
		return nil
	}
	return errors.New("synthetic issuer scheme and TLS identity must agree")
}

func (p *provider) handler() http.Handler {
	if p.proofReplay == nil {
		p.proofReplay = auth.NewMemoryDPoPReplayStore()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("/jwks.json", p.jwks)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("/authorize", p.authorize)
	mux.HandleFunc("/token", p.token)
	return mux
}

func (p *provider) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"issuer":                                p.issuer,
		"authorization_endpoint":                p.issuer + "/authorize",
		"token_endpoint":                        p.issuer + "/token",
		"jwks_uri":                              p.issuer + "/jwks.json",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"dpop_signing_alg_values_supported":     []string{"ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "RS256", "RS384", "RS512", "EdDSA"},
		"grant_types_supported":                 []string{"authorization_code", "client_credentials"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      sortedUnique(append(append(append([]string{}, p.humanClient.allowedScopes...), p.software.allowedScopes...), p.service.allowedScopes...)),
	})
}

func (p *provider) jwks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{"keys": []map[string]string{{
		"kty": "RSA",
		"kid": p.kid,
		"use": "sig",
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(p.key.PublicKey.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.key.PublicKey.E)).Bytes()),
	}}})
}

func (p *provider) authorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	values := r.PostForm
	if r.Method == http.MethodGet {
		values = r.URL.Query()
	}
	fail := func(message string, code int) {
		w.WriteHeader(code)
		fmt.Fprint(w, loginPage(values, message))
	}
	if values.Get("response_type") != "code" || values.Get("client_id") != p.humanClient.id || !contains(p.humanClient.redirectURIs, values.Get("redirect_uri")) {
		http.Error(w, "invalid authorization request", http.StatusBadRequest)
		return
	}
	scopes, err := parseRequestedScopes(values.Get("scope"), p.humanClient.allowedScopes)
	if err != nil || values.Get("code_challenge_method") != "S256" || !validPKCE(values.Get("code_challenge")) || values.Get("state") == "" || len(values.Get("state")) > 512 || len(values.Get("nonce")) > 512 {
		http.Error(w, "invalid authorization request", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodGet || values.Get("username") == "" {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, loginPage(values, ""))
		return
	}
	if subtle.ConstantTimeCompare([]byte(values.Get("username")), []byte(p.humanUser)) != 1 || subtle.ConstantTimeCompare([]byte(values.Get("password")), []byte(p.humanPass)) != 1 {
		fail("Invalid synthetic credentials.", http.StatusUnauthorized)
		return
	}
	code, err := randomValue(32)
	if err != nil {
		http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
		return
	}
	now := p.now().UTC()
	p.mu.Lock()
	for key, item := range p.codes {
		if !item.expires.After(now) {
			delete(p.codes, key)
		}
	}
	p.codes[code] = authorization{subject: p.humanSubject, clientID: p.humanClient.id, redirectURI: values.Get("redirect_uri"), scopes: scopes, challenge: values.Get("code_challenge"), nonce: values.Get("nonce"), expires: now.Add(authorizationCode)}
	p.mu.Unlock()
	redirect, _ := url.Parse(values.Get("redirect_uri"))
	query := redirect.Query()
	query.Set("code", code)
	query.Set("state", values.Get("state"))
	redirect.RawQuery = query.Encode()
	w.Header().Set("Location", redirect.String())
	w.WriteHeader(http.StatusSeeOther)
}

func (p *provider) token(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	if r.ParseForm() != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form")
		return
	}
	jkt := ""
	if len(r.Header.Values("DPoP")) > 0 {
		var err error
		jkt, err = auth.VerifyDPoPTokenRequest(r.Context(), r, p.proofReplay, p.now())
		if err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_dpop_proof", "invalid proof")
			return
		}
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		p.authorizationCodeToken(w, r, jkt)
	case "client_credentials":
		p.clientCredentialsToken(w, r, jkt)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "unsupported grant type")
	}
}

func (p *provider) authorizationCodeToken(w http.ResponseWriter, r *http.Request, jkt string) {
	clientID, _, ok := requestClient(r)
	if !ok || clientID != p.humanClient.id || r.PostForm.Get("redirect_uri") == "" {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client")
		return
	}
	code := r.PostForm.Get("code")
	p.mu.Lock()
	grant, found := p.codes[code]
	if found {
		delete(p.codes, code)
	}
	p.mu.Unlock()
	if !found || !grant.expires.After(p.now().UTC()) || grant.redirectURI != r.PostForm.Get("redirect_uri") || grant.clientID != clientID {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid authorization code")
		return
	}
	verifier := r.PostForm.Get("code_verifier")
	if !validCodeVerifier(verifier) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid code verifier")
		return
	}
	digest := sha256.Sum256([]byte(verifier))
	if subtle.ConstantTimeCompare([]byte(grant.challenge), []byte(base64.RawURLEncoding.EncodeToString(digest[:]))) != 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "code verifier mismatch")
		return
	}
	now := p.now().UTC()
	expires := now.Add(p.tokenTTL)
	claims := p.baseClaims(grant.subject, grant.scopes, now, expires)
	tokenType := "Bearer"
	if jkt != "" {
		claims["cnf"] = map[string]string{"jkt": jkt}
		tokenType = "DPoP"
	}
	access, err := p.signJWT(accessTokenType, claims)
	if err != nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "signing unavailable")
		return
	}
	idClaims := p.baseClaims(grant.subject, grant.scopes, now, expires)
	idClaims["aud"] = clientID
	if grant.nonce != "" {
		idClaims["nonce"] = grant.nonce
	}
	idClaims["auth_time"] = now.Unix()
	idToken, err := p.signJWT(idTokenType, idClaims)
	if err != nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "signing unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"access_token": access, "id_token": idToken, "token_type": tokenType, "expires_in": int(p.tokenTTL.Seconds()), "scope": strings.Join(grant.scopes, " ")})
}

func (p *provider) clientCredentialsToken(w http.ResponseWriter, r *http.Request, jkt string) {
	clientID, secret, ok := requestClient(r)
	if !ok {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client")
		return
	}
	client, found := p.machineClient(clientID)
	if !found || subtle.ConstantTimeCompare([]byte(secret), []byte(client.secret)) != 1 {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client")
		return
	}
	scopes, err := parseRequestedScopes(r.PostForm.Get("scope"), client.allowedScopes)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "scope denied")
		return
	}
	now := p.now().UTC()
	expires := now.Add(p.tokenTTL)
	claims := p.baseClaims(client.subject, scopes, now, expires)
	tokenType := "Bearer"
	if jkt != "" {
		claims["cnf"] = map[string]string{"jkt": jkt}
		tokenType = "DPoP"
	}
	token, err := p.signJWT(accessTokenType, claims)
	if err != nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "signing unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"access_token": token, "token_type": tokenType, "expires_in": int(p.tokenTTL.Seconds()), "scope": strings.Join(scopes, " ")})
}

func (p *provider) machineClient(clientID string) (credentialClient, bool) {
	switch clientID {
	case p.software.id:
		return p.software, true
	case p.service.id:
		return p.service, true
	default:
		return credentialClient{}, false
	}
}

func (p *provider) baseClaims(subject string, scopes []string, now, expires time.Time) map[string]interface{} {
	value, _ := randomValue(18)
	return map[string]interface{}{"iss": p.issuer, "aud": p.audience, "sub": subject, "iat": now.Unix(), "nbf": now.Unix(), "exp": expires.Unix(), "jti": value, "scope": strings.Join(scopes, " ")}
}

func (p *provider) signJWT(tokenType string, claims map[string]interface{}) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": tokenType, "kid": p.kid})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(body))
	signature, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return body + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func requestClient(r *http.Request) (string, string, bool) {
	if id, secret, ok := r.BasicAuth(); ok {
		// OAuth client_secret_basic form-encodes each component before
		// constructing the HTTP Basic credential (RFC 6749 section 2.3.1).
		decodedID, idErr := url.QueryUnescape(id)
		decodedSecret, secretErr := url.QueryUnescape(secret)
		return decodedID, decodedSecret, idErr == nil && secretErr == nil && decodedID != ""
	}
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	return id, secret, id != ""
}

func loginPage(values url.Values, message string) string {
	var fields strings.Builder
	for _, name := range []string{"response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method"} {
		fmt.Fprintf(&fields, `<input type="hidden" name="%s" value="%s">`, html.EscapeString(name), html.EscapeString(values.Get(name)))
	}
	if message == "" {
		message = "Synthetic reference login."
	}
	return `<!doctype html><html><head><meta charset="utf-8"><title>Garden identity reference</title></head><body><main><h1>Garden identity reference</h1><p>` + html.EscapeString(message) + `</p><form method="post" action="/authorize">` + fields.String() + `<label>Username <input name="username" autocomplete="username"></label><label>Password <input type="password" name="password" autocomplete="current-password"></label><button type="submit">Authenticate</button></form></main></body></html>`
}

func parseRequestedScopes(raw string, allowed []string) ([]string, error) {
	requested, err := validateScopes(strings.Fields(raw))
	if err != nil || len(requested) == 0 {
		return nil, errors.New("scope required")
	}
	for _, scope := range requested {
		if !contains(allowed, scope) {
			return nil, errors.New("scope denied")
		}
	}
	return requested, nil
}

func scopesFromEnv(name string) ([]string, error) {
	raw := strings.Split(os.Getenv(name), ",")
	values := make([]string, 0, len(raw))
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item != "" {
			values = append(values, item)
		}
	}
	return validateScopes(values)
}

func validateScopes(values []string) ([]string, error) {
	if len(values) == 0 || len(values) > 64 {
		return nil, errors.New("invalid scopes")
	}
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || len(value) > 200 || strings.ContainsAny(value, " \t\r\n") || seen[value] {
			return nil, errors.New("invalid scopes")
		}
		seen[value] = true
		result = append(result, value)
	}
	return result, nil
}

func validPKCE(value string) bool {
	if len(value) < 43 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !(r >= 'A' && r <= 'Z') && !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func validCodeVerifier(value string) bool { return validPKCE(value) }

func randomValue(bytes int) (string, error) {
	raw := make([]byte, bytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func sortedUnique(values []string) []string {
	seen := map[string]bool{}
	result := []string{}
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func writeJSON(w http.ResponseWriter, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

func signingKeyID(public *rsa.PublicKey) string {
	sum := sha256.Sum256(public.N.Bytes())
	return "garden-reference-" + hex.EncodeToString(sum[:6])
}

func writeSigningKey(path string) error { return writeSigningKeyMode(path, 0600) }

func writeSigningKeyMode(path string, mode os.FileMode) error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create signing key: %w", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
	}()
	if err = pem.Encode(file, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	closed = true
	return os.Chmod(path, mode)
}

func loadSigningKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("signing key unavailable")
	}
	block, rest := pem.Decode(data)
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("invalid signing key")
	}
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if key, ok := parsed.(*rsa.PrivateKey); ok && key.Validate() == nil {
			return key, nil
		}
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil && key.Validate() == nil {
		return key, nil
	}
	return nil, errors.New("invalid signing key")
}

func checkHealth(raw string) error {
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Get(raw)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1024))
	if err != nil || response.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "ok" {
		return errors.New("healthcheck failed")
	}
	return nil
}
