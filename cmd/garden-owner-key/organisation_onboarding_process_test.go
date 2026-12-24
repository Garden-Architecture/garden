package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/foundation"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/store"
)

// Run explicitly with an isolated PostgreSQL fixture. This exercises the
// actual Product process and its opt-in owner-admin route, not only handlers.
func TestOrganisationOnboardingActualServiceRestart(t *testing.T) {
	if os.Getenv("GA_ORGANISATION_PROCESS") != "1" {
		t.Skip("isolated process exercise not requested")
	}
	people, product, decisions := onboardingStore(t), onboardingStore(t), onboardingStore(t)
	dsn := func(st *store.PostgresStore) string {
		t.Helper()
		var schema string
		if err := st.DB().QueryRow("SELECT current_schema()").Scan(&schema); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(os.Getenv("GARDEN_TEST_DATABASE_URL"))
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		return u.String()
	}
	base, err := os.MkdirTemp("", "garden-org-process-owner-")
	if err != nil {
		t.Fatal(err)
	}
	// Retain this uniquely named synthetic fixture and its evidence.
	dir := filepath.Join(base, ".garden-owner-named-candidate")
	if _, err = createKey(dir); err != nil {
		t.Fatal(err)
	}
	key, err := readKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	verifier := auth.Verifier{PublicKey: key.Public().(ed25519.PublicKey), Issuer: "local-garden-candidate-issuer", Audience: "garden-local-candidate", Now: clock}
	founder := auth.Principal{Subject: "owner:local", Participant: "person:owner", Tenant: "garden.named.candidate", Issuer: verifier.Issuer, Audience: verifier.Audience, Scopes: []string{"garden.genesis", "people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	token, err := auth.SignEd25519(founder, key)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := verifier.Authenticate(context.Background(), token, "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = foundation.EstablishLocalFoundation(ctx, people, product, founder.Tenant, founder.Participant, "grant:owner-manager", clock); err != nil {
		t.Fatal(err)
	}
	fixtureTLS := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	fixtureCert := fixtureTLS.TLS.Certificates[0]
	fixtureTLS.Close()
	certPath, keyPath := filepath.Join(base, "service.crt"), filepath.Join(base, "service.key")
	if err = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixtureCert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(fixtureCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(fixtureCert.Certificate[0])
	pin := hex.EncodeToString(digest[:])
	bin := filepath.Join(base, "garden-ledger")
	build := exec.Command("go", "build", "-o", bin, "./cmd/garden-ledger")
	build.Dir = "../.."
	if out, e := build.CombinedOutput(); e != nil {
		t.Fatalf("service build: %v %s", e, out)
	}
	start := func() (*exec.Cmd, string) {
		t.Helper()
		c := exec.Command(bin)
		c.Env = append(os.Environ(), "GARDEN_TARGET_DSN="+dsn(product), "GARDEN_PEOPLE_DSN="+dsn(people), "GARDEN_DECISION_DSN="+dsn(decisions), "GARDEN_ADMIN_PEOPLE_DSN="+dsn(people), "GARDEN_ADMIN_DECISION_DSN="+dsn(decisions), "GARDEN_OPERATIONAL_PROFILE=local-owner", "GARDEN_ORGANISATION_ONBOARDING=1", "GARDEN_ORGANISATION_ADMIN=1", "GARDEN_TLS_CERT_FILE="+certPath, "GARDEN_TLS_KEY_FILE="+keyPath, "GARDEN_TENANT="+founder.Tenant, "GARDEN_LEDGER_ID=product", "GARDEN_ISSUER="+founder.Issuer, "GARDEN_AUDIENCE="+founder.Audience, "GARDEN_AUTH_ED25519_PUBLIC_BASE64="+base64.StdEncoding.EncodeToString(verifier.PublicKey), "GARDEN_BIND=127.0.0.1:0")
		pipe, e := c.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		var stderr bytes.Buffer
		c.Stderr = &stderr
		if e = c.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() {
			if c.ProcessState == nil {
				_ = c.Process.Signal(syscall.SIGTERM)
				_ = c.Wait()
			}
		})
		line, e := bufio.NewReader(pipe).ReadString('\n')
		if e != nil || !strings.HasPrefix(line, "listening ") {
			_ = c.Wait()
			t.Fatalf("service startup: %v %s", e, stderr.String())
		}
		return c, "https://" + strings.TrimSpace(strings.TrimPrefix(line, "listening "))
	}
	stop := func(c *exec.Cmd) {
		t.Helper()
		if e := c.Process.Signal(syscall.SIGTERM); e != nil {
			t.Fatal(e)
		}
		if e := c.Wait(); e != nil {
			t.Fatal(e)
		}
	}
	request := governance.OrganisationOnboarding{Version: "1", Tenant: founder.Tenant, PeopleLedger: "people", Owner: founder.Participant, Target: "organisation", ManagerGrant: "grant:org-process", RequestID: "0123456789abcdef0123456789abcdef", IssuedAt: now, RequestExpires: now.Add(10 * time.Minute), ManagerExpires: now.Add(24 * time.Hour)}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	first, address := start()
	state, op, err := ownerOrganisationOnboarding(context.Background(), dir, address, certPath, pin, bytes.NewReader(raw), key, now)
	if err != nil || state != "committed" || op == nil {
		t.Fatalf("onboarding: %s %v", state, err)
	}
	stop(first)
	second, restarted := start()
	if restarted == address {
		t.Log("OS reused the same loopback port; changed-port case covered by the journal test")
	}
	state, recovered, err := ownerOrganisationOnboarding(context.Background(), dir, restarted, certPath, pin, bytes.NewReader(raw), key, now)
	if err != nil || state != "committed" || recovered == nil || recovered.ID != op.ID {
		t.Fatalf("restart recovery: %s %v", state, err)
	}
	stop(second)
	if ok, e := governance.CheckGrant(ctx, people, request.ManagerGrant, founder.Participant, "manage", "organisation", time.Now()); e != nil || !ok {
		t.Fatal(fmt.Errorf("manager grant unavailable: %v", e))
	}
}
