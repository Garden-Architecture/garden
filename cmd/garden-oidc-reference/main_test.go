package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testHumanUser     = "human@example.test"
	testHumanPass     = "synthetic-human-password"
	testHumanSubject  = "human:garden-owner"
	testHumanClient   = "garden-human-cli"
	testHumanRedirect = "http://127.0.0.1:18080/callback"
	testSoftwareID    = "software-client"
	testSoftwarePass  = "synthetic-software-secret"
	testSoftwareSub   = "software:garden-agent"
	testServiceID     = "service-client"
	testServicePass   = "synthetic-service-secret"
	testServiceSub    = "service:garden-worker"
	testAudience      = "garden-api"
)

func TestClientSecretBasicDecodesFormEncodedCredentials(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/token", nil)
	request.SetBasicAuth("software%2Dclient", "synthetic%5Fsecret")
	id, secret, ok := requestClient(request)
	if !ok || id != "software-client" || secret != "synthetic_secret" {
		t.Fatal("form-encoded OAuth client credentials were not decoded")
	}
}

func TestReferenceProviderSupportsDistinctHumanSoftwareAndServiceFlows(t *testing.T) {
	p, server := newTestReferenceProvider(t)
	_ = p

	response, err := http.Get(server.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var discovery map[string]interface{}
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&discovery) != nil || discovery["issuer"] != server.URL {
		t.Fatalf("invalid discovery: %d %#v %v", response.StatusCode, discovery, err)
	}
	response.Body.Close()

	software := testClientToken(t, server.URL, testSoftwareID, testSoftwarePass, "ledger.read:target ledger.plan ledger.apply")
	service := testClientToken(t, server.URL, testServiceID, testServicePass, "ledger.read:target ledger.plan")
	if software["sub"] == service["sub"] || software["sub"] != testSoftwareSub || service["sub"] != testServiceSub {
		t.Fatalf("machine identities not distinct: %v %v", software, service)
	}
	if software["jti"] == service["jti"] || software["aud"] != testAudience {
		t.Fatalf("machine token claims invalid: %v %v", software, service)
	}

	access, idToken, code, verifier := testHumanToken(t, server.URL, testHumanUser, testHumanPass)
	if payload := testJWTPayload(t, access); payload["sub"] != testHumanSubject || payload["aud"] != testAudience {
		t.Fatalf("human access-token claims invalid: %v", payload)
	}
	if payload := testJWTPayload(t, idToken); payload["sub"] != testHumanSubject || payload["aud"] != testHumanClient {
		t.Fatalf("human ID-token claims invalid: %v", payload)
	}
	if header := testJWTHeader(t, access); header["typ"] != accessTokenType {
		t.Fatalf("human access token type invalid: %v", header)
	}

	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {testHumanClient}, "code": {code}, "redirect_uri": {testHumanRedirect}, "code_verifier": {verifier}}
	response, err = http.PostForm(server.URL+"/token", form)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("authorization code replay returned %d", response.StatusCode)
	}
}

func TestReferenceProviderRejectsInvalidCredentialsAndScopes(t *testing.T) {
	_, server := newTestReferenceProvider(t)
	for _, item := range []struct {
		name, id, secret, scope string
		status                  int
		errorCode               string
	}{
		{"wrong client secret", testSoftwareID, "incorrect", "ledger.plan", http.StatusUnauthorized, "invalid_client"},
		{"out-of-grant scope", testSoftwareID, testSoftwarePass, "ledger.plan people.grant", http.StatusBadRequest, "invalid_scope"},
		{"service apply", testServiceID, testServicePass, "ledger.apply", http.StatusBadRequest, "invalid_scope"},
	} {
		status, body := testClientTokenResponse(t, server.URL, item.id, item.secret, item.scope)
		if status != item.status || !strings.Contains(string(body), item.errorCode) {
			t.Fatalf("%s returned %d %s", item.name, status, body)
		}
	}
	verifier := strings.Repeat("v", 43)
	digest := sha256.Sum256([]byte(verifier))
	form := testAuthorizeForm(testHumanUser, "wrong-password", base64.RawURLEncoding.EncodeToString(digest[:]))
	response, err := http.PostForm(server.URL+"/authorize", form)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong human password returned %d", response.StatusCode)
	}
}

func TestSigningKeyIsRetainedAndNeverOverwritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "signing.pem")
	if err := writeSigningKey(path); err != nil {
		t.Fatal(err)
	}
	first, err := loadSigningKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = writeSigningKey(path); err == nil {
		t.Fatal("signing-key overwrite was accepted")
	}
	second, err := loadSigningKey(path)
	if err != nil || first.PublicKey.N.Cmp(second.PublicKey.N) != 0 || first.PublicKey.E != second.PublicKey.E {
		t.Fatalf("signing key changed: %v", err)
	}
	if signingKeyID(&first.PublicKey) != signingKeyID(&second.PublicKey) {
		t.Fatal("key identifier changed after reload")
	}
}

func newTestReferenceProvider(t *testing.T) (*provider, *httptest.Server) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &provider{
		audience:     testAudience,
		key:          key,
		kid:          signingKeyID(&key.PublicKey),
		now:          time.Now,
		tokenTTL:     5 * time.Minute,
		humanUser:    testHumanUser,
		humanPass:    testHumanPass,
		humanSubject: testHumanSubject,
		humanClient:  credentialClient{id: testHumanClient, allowedScopes: []string{"ledger.read:target", "ledger.plan", "ledger.apply"}, public: true, redirectURIs: []string{testHumanRedirect}},
		software:     credentialClient{id: testSoftwareID, secret: testSoftwarePass, subject: testSoftwareSub, allowedScopes: []string{"ledger.read:target", "ledger.plan", "ledger.apply"}},
		service:      credentialClient{id: testServiceID, secret: testServicePass, subject: testServiceSub, allowedScopes: []string{"ledger.read:target", "ledger.plan"}},
		codes:        make(map[string]authorization),
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(p.handler())
	server.Listener = listener
	server.Start()
	p.issuer = server.URL
	t.Cleanup(server.Close)
	return p, server
}

func testHumanToken(t *testing.T, issuer, username, password string) (string, string, string, string) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	verifier := base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256([]byte(verifier))
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.PostForm(issuer+"/authorize", testAuthorizeForm(username, password, base64.RawURLEncoding.EncodeToString(digest[:])))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("authorization returned %d", response.StatusCode)
	}
	location, err := url.Parse(response.Header.Get("Location"))
	if err != nil || location.Query().Get("code") == "" {
		t.Fatal("authorization code missing")
	}
	code := location.Query().Get("code")
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {testHumanClient}, "code": {code}, "redirect_uri": {testHumanRedirect}, "code_verifier": {verifier}}
	tokenResponse, err := http.PostForm(issuer+"/token", form)
	if err != nil {
		t.Fatal(err)
	}
	defer tokenResponse.Body.Close()
	if tokenResponse.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(tokenResponse.Body, 4096))
		t.Fatalf("token exchange returned %d %s", tokenResponse.StatusCode, body)
	}
	var result struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	if json.NewDecoder(tokenResponse.Body).Decode(&result) != nil || result.AccessToken == "" || result.IDToken == "" {
		t.Fatal("human tokens missing")
	}
	return result.AccessToken, result.IDToken, code, verifier
}

func testAuthorizeForm(username, password, challenge string) url.Values {
	return url.Values{
		"response_type":         {"code"},
		"client_id":             {testHumanClient},
		"redirect_uri":          {testHumanRedirect},
		"scope":                 {"ledger.read:target ledger.plan ledger.apply"},
		"state":                 {"test-state"},
		"nonce":                 {"test-nonce"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"username":              {username},
		"password":              {password},
	}
}

func testClientToken(t *testing.T, issuer, id, secret, scope string) map[string]interface{} {
	t.Helper()
	status, body := testClientTokenResponse(t, issuer, id, secret, scope)
	if status != http.StatusOK {
		t.Fatalf("client token returned %d %s", status, body)
	}
	var result struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(body, &result) != nil || result.AccessToken == "" {
		t.Fatalf("client token missing: %s", body)
	}
	return testJWTPayload(t, result.AccessToken)
}

func testClientTokenResponse(t *testing.T, issuer, id, secret, scope string) (int, []byte) {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}
	request, err := http.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(id, secret)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, body
}

func testJWTPayload(t *testing.T, token string) map[string]interface{} {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("invalid JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]interface{}
	if json.Unmarshal(raw, &payload) != nil {
		t.Fatal("invalid JWT payload")
	}
	return payload
}

func testJWTHeader(t *testing.T, token string) map[string]interface{} {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("invalid JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header map[string]interface{}
	if json.Unmarshal(raw, &header) != nil {
		t.Fatal("invalid JWT header")
	}
	return header
}

func TestSyntheticIssuerTransportMatchesConfiguredScheme(t *testing.T) {
	for _, tc := range []struct {
		scheme, cert, key string
		wantError         bool
	}{
		{"http", "", "", false}, {"https", "cert", "key", false}, {"http", "cert", "key", true}, {"https", "", "", true}, {"https", "cert", "", true}, {"ftp", "", "", true},
	} {
		err := validateReferenceTransport(tc.scheme, tc.cert, tc.key)
		if (err != nil) != tc.wantError {
			t.Errorf("scheme %q: %v", tc.scheme, err)
		}
	}
}
