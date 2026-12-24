package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
)

func TestScopedCredentialRenewalRemainsWithinRecordedAuthority(t *testing.T) {
	_, dsn := database(t)
	_, productDSN := database(t)
	_, decisionDSN := database(t)
	people, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer people.Close()
	product, err := store.NewPostgresStore(productDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer product.Close()
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	tenant := "tenant.scoped-renewal"
	owner, ownerCtx := seedIdentityOwner(t, people, tenant, "product", now)
	if err = ledgeridentity.BindNew(ownerCtx, product, ledgeridentity.Identity{Tenant: tenant, Ledger: "product", Validator: productledger.ValidatorID}, now); err != nil {
		t.Fatal(err)
	}
	seedIdentityParticipant(t, people, ownerCtx, owner.Participant, tenant, "software:reader")
	manager := seedManagerGrant(t, people, ownerCtx, owner.Participant, tenant, "product", now)
	grant := governance.Grant{ID: "grant:observe", Subject: "software:reader", Permission: "observe-product", TargetLedger: "product", TargetResource: "product:allowed", Purpose: "review", PolicyVersion: governance.ProductSubtreeObservationPolicyVersion, AllowedResources: []string{"goal:allowed"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(7 * time.Minute)}
	if _, err = governance.ManageGrant(ownerCtx, people, tenant, manager, "create", grant, clock); err != nil {
		t.Fatal(err)
	}
	renewal := governance.Grant{ID: "grant:renew", Subject: grant.Subject, Permission: "renew-scoped-credential", TargetLedger: "product", TargetResource: grant.Subject, Purpose: grant.Purpose, PolicyVersion: governance.ScopedCredentialRenewalPolicyVersion, AllowedResources: []string{grant.ID}, AllowedIncrements: []string{"ledger.observe-product:product"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(8 * time.Minute)}
	if _, err = governance.ManageGrant(ownerCtx, people, tenant, manager, "create", renewal, clock); err != nil {
		t.Fatal(err)
	}
	connection := governance.Connection{ID: "connection:renew", Participant: grant.Subject, TargetLedger: "product", Purpose: grant.Purpose, Actions: []string{"renew"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(9 * time.Minute)}
	if _, err = governance.ManageConnection(ownerCtx, people, tenant, manager, "issue", connection, clock); err != nil {
		t.Fatal(err)
	}
	readOnly := connection
	readOnly.ID = "connection:read-only"
	readOnly.Actions = []string{"read"}
	if _, err = governance.ManageConnection(ownerCtx, people, tenant, manager, "issue", readOnly, clock); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := auth.Principal{CredentialID: "credential:old", Subject: "reader", Participant: grant.Subject, Tenant: tenant, Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.observe-product:product"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(2 * time.Minute).Unix()}
	normalized, err := auth.NormalizeParticipantPublicKey(auth.ParticipantAlgorithmEd25519, pub)
	if err != nil {
		t.Fatal(err)
	}
	old := governance.Credential{ID: p.CredentialID, Subject: p.Subject, Participant: p.Participant, Issuer: p.Issuer, Audience: p.Audience, AllowedScopes: p.Scopes, ParticipantPublicKey: base64.StdEncoding.EncodeToString(pub), ParticipantKeyAlgorithm: normalized.Algorithm, ParticipantKeyFingerprint: normalized.Fingerprint, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(3 * time.Minute)}
	if _, err = governance.ManageCredential(ownerCtx, people, tenant, manager, "product", "issue", old, clock); err != nil {
		t.Fatal(err)
	}
	token, err := auth.SignEd25519(p, priv)
	if err != nil {
		t.Fatal(err)
	}
	verifier := auth.Verifier{PublicKey: pub, Issuer: p.Issuer, Audience: p.Audience, Now: clock}
	actorCtx, err := verifier.Authenticate(context.Background(), token, p.Scopes[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err = governance.CheckGrantAt(actorCtx, people, renewal.ID, p.Participant, renewal.Permission, "product", 1, now); err == nil {
		t.Fatal("generic grant check ignored renewal policy")
	}
	if _, err = governance.RenewScopedCredential(actorCtx, people, tenant, "product", renewal.ID, readOnly.ID, "credential:denied", now.Add(6*time.Minute), clock); err == nil {
		t.Fatal("read-only connection enabled renewal")
	}
	if _, err = governance.RenewScopedCredential(actorCtx, people, tenant, "product", renewal.ID, connection.ID, "credential:too-long", now.Add(8*time.Minute), clock); err == nil {
		t.Fatal("renewal outlived disclosure authority")
	}
	op, err := governance.RenewScopedCredential(actorCtx, people, tenant, "product", renewal.ID, connection.ID, "credential:new", now.Add(6*time.Minute), clock)
	if err != nil || op == nil {
		t.Fatalf("renewal: %v", err)
	}
	position, err := people.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := people.OpenTx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	n, err := tx.GetNode(context.Background(), "credential:new", position)
	_ = tx.Rollback()
	if err != nil || n == nil || n.Meta["renewed_from"] != old.ID || n.Meta["renewal_grant"] != renewal.ID || n.Meta["disclosure_authority"] != grant.ID || n.Meta["policy_version"] != governance.ScopedCredentialRenewalPolicyVersion || n.Meta["participant_public_key"] != old.ParticipantPublicKey || n.Meta["participant_key_algorithm"] != normalized.Algorithm || n.Meta["participant_key_fingerprint"] != normalized.Fingerprint {
		t.Fatalf("renewal provenance: %v", err)
	}
	recorded, err := json.Marshal(op)
	if err != nil || strings.Contains(string(recorded), token) {
		t.Fatal("bearer leaked")
	}
	newPrincipal := p
	newPrincipal.CredentialID = "credential:new"
	newPrincipal.IssuedAt = now.Unix()
	newPrincipal.ExpiresAt = now.Add(5 * time.Minute).Unix()
	if err = governance.CheckCredential(context.Background(), people, newPrincipal, "product", now.Add(4*time.Minute)); err != nil {
		t.Fatalf("renewal did not survive prior expiry: %v", err)
	}
	if _, err = governance.RenewScopedCredential(actorCtx, people, tenant, "product", renewal.ID, connection.ID, "credential:new", now.Add(6*time.Minute), clock); err == nil {
		t.Fatal("reused credential identity")
	}
	tlsPub, tlsPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-renewal"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, tlsPub, tlsPriv)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(tlsPriv)
	if err != nil {
		t.Fatal(err)
	}
	tlsDir := identityClientTempDir(t)
	certPath, keyPath := filepath.Join(tlsDir, "cert.pem"), filepath.Join(tlsDir, "key.pem")
	if err = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0600); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}
	executable := filepath.Join(identityClientTempDir(t), "garden-ledger")
	build := exec.Command("go", "build", "-o", executable, "./cmd/garden-ledger")
	build.Dir = "../.."
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build Ledger: %v %s", err, output)
	}
	start := func() (*exec.Cmd, string) {
		t.Helper()
		child := exec.Command(executable)
		child.Env = append(os.Environ(), "GARDEN_TARGET_DSN="+productDSN, "GARDEN_PEOPLE_DSN="+dsn, "GARDEN_ADMIN_PEOPLE_DSN="+dsn, "GARDEN_DECISION_DSN="+decisionDSN, "GARDEN_TENANT="+tenant, "GARDEN_LEDGER_ID=product", "GARDEN_OPERATIONAL_PROFILE=local-owner", "GARDEN_TLS_CERT_FILE="+certPath, "GARDEN_TLS_KEY_FILE="+keyPath, "GARDEN_ISSUER="+p.Issuer, "GARDEN_AUDIENCE="+p.Audience, "GARDEN_AUTH_ED25519_PUBLIC_BASE64="+base64.StdEncoding.EncodeToString(pub), "GARDEN_SCOPED_CREDENTIAL_RENEWAL=1", "GARDEN_BIND=127.0.0.1:0")
		out, err := child.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		child.Stderr = &stderr
		if err = child.Start(); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(out).ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "listening ") {
			t.Fatalf("renewal service: %v %s", err, stderr.String())
		}
		return child, "https://" + strings.TrimSpace(strings.TrimPrefix(line, "listening "))
	}
	post := func(origin, bearer, newID, conn string, end time.Time) (int, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]interface{}{"renewal_grant": renewal.ID, "connection": conn, "new_credential": newID, "effective_until": end})
		req, err := http.NewRequest(http.MethodPost, origin+"/v1/scoped-credential-renewal", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		result, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(result)
	}
	child, origin := start()
	status, body := post(origin, token, "credential:service", connection.ID, now.Add(6*time.Minute))
	if status != http.StatusOK || strings.Contains(body, token) {
		t.Fatalf("renewal interface: %d %s", status, body)
	}
	if status, _ = post(origin, token, "credential:service", connection.ID, now.Add(6*time.Minute)); status == http.StatusOK {
		t.Fatal("duplicate credential accepted")
	}
	if status, _ = post(origin, token, "credential:no-renew", readOnly.ID, now.Add(6*time.Minute)); status == http.StatusOK {
		t.Fatal("read-only connection renewed")
	}
	_ = child.Process.Kill()
	_ = child.Wait()
	child, origin = start()
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	servicePrincipal := p
	servicePrincipal.CredentialID = "credential:service"
	servicePrincipal.IssuedAt = time.Now().UTC().Unix()
	servicePrincipal.ExpiresAt = now.Add(5 * time.Minute).Unix()
	serviceToken, err := auth.SignEd25519(servicePrincipal, priv)
	if err != nil {
		t.Fatal(err)
	}
	if status, body = post(origin, serviceToken, "credential:after-restart", connection.ID, now.Add(6*time.Minute)); status != http.StatusOK || strings.Contains(body, serviceToken) {
		t.Fatalf("renewal after restart: %d %s", status, body)
	}
	if _, err = governance.ManageGrant(ownerCtx, people, tenant, manager, "revoke", governance.Grant{ID: grant.ID, TargetLedger: "product"}, clock); err != nil {
		t.Fatal(err)
	}
	if _, err = governance.RenewScopedCredential(actorCtx, people, tenant, "product", renewal.ID, connection.ID, "credential:revoked", now.Add(6*time.Minute), clock); err == nil {
		t.Fatal("revoked disclosure authority enabled renewal")
	}
}
