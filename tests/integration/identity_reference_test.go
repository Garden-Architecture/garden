package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/gardengate"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
	"github.com/coreos/go-oidc/v3/oidc"
)

func TestSelfHostedIdentityReference(t *testing.T) {
	issuer := os.Getenv("GARDEN_TEST_OIDC_ISSUER")
	if issuer == "" {
		t.Skip("containerized identity reference not configured")
	}
	restartContainer := requiredIdentityEnv(t, "GARDEN_TEST_OIDC_RESTART_CONTAINER")
	humanUsername := requiredIdentityEnv(t, "GARDEN_TEST_OIDC_HUMAN_USERNAME")
	humanPassword := requiredIdentityEnv(t, "GARDEN_TEST_OIDC_HUMAN_PASSWORD")
	humanClient := requiredIdentityEnv(t, "GARDEN_TEST_OIDC_HUMAN_CLIENT_ID")
	humanRedirect := requiredIdentityEnv(t, "GARDEN_TEST_OIDC_HUMAN_REDIRECT_URI")
	humanSubject := requiredIdentityEnv(t, "GARDEN_TEST_OIDC_HUMAN_SUBJECT")
	softwareClient := requiredIdentityEnv(t, "GARDEN_TEST_OIDC_SOFTWARE_CLIENT_ID")
	softwareSecret := requiredIdentityEnv(t, "GARDEN_TEST_OIDC_SOFTWARE_CLIENT_SECRET")
	softwareSubject := requiredIdentityEnv(t, "GARDEN_TEST_OIDC_SOFTWARE_SUBJECT")
	serviceClient := requiredIdentityEnv(t, "GARDEN_TEST_OIDC_SERVICE_CLIENT_ID")
	serviceSecret := requiredIdentityEnv(t, "GARDEN_TEST_OIDC_SERVICE_CLIENT_SECRET")
	serviceSubject := requiredIdentityEnv(t, "GARDEN_TEST_OIDC_SERVICE_SUBJECT")

	_, peopleDSN := database(t)
	_, decisionsDSN := database(t)
	_, targetDSN := database(t)
	open := func(dsn string) *store.PostgresStore {
		t.Helper()
		result, err := store.NewPostgresStore(dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { result.Close() })
		return result
	}
	people, decisions, target := open(peopleDSN), open(decisionsDSN), open(targetDSN)
	now := time.Now().UTC().Truncate(time.Second)
	tenant, ledgerID := "tenant.identity-reference", "product"
	owner, verified := seedIdentityOwner(t, people, tenant, ledgerID, now)
	for _, participant := range []string{"person:garden-owner", "software:garden-agent", "service:garden-worker"} {
		seedIdentityParticipant(t, people, verified, owner.Participant, tenant, participant)
	}
	manager := seedManagerGrant(t, people, verified, owner.Participant, tenant, ledgerID, now)
	bindings := []governance.IdentityBinding{
		{ID: "binding:identity-reference-human", Issuer: issuer, Subject: humanSubject, Participant: "person:garden-owner", AllowedScopes: []string{"ledger.read:product", "ledger.plan", "ledger.apply"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)},
		{ID: "binding:identity-reference-software", Issuer: issuer, Subject: softwareSubject, Participant: "software:garden-agent", AllowedScopes: []string{"ledger.read:product", "ledger.plan", "ledger.apply"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)},
		{ID: "binding:identity-reference-service", Issuer: issuer, Subject: serviceSubject, Participant: "service:garden-worker", AllowedScopes: []string{"ledger.read:product", "ledger.plan"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)},
	}
	for _, binding := range bindings {
		if _, err := governance.ManageIdentityBinding(verified, people, tenant, manager, ledgerID, "issue", binding, func() time.Time { return now }); err != nil {
			t.Fatal(err)
		}
	}

	humanToken, humanIDToken := identityHumanToken(t, issuer, humanClient, humanRedirect, humanUsername, humanPassword, "ledger.read:product ledger.plan ledger.apply")
	humanVerifier, err := oidc.NewProvider(context.Background(), issuer)
	if err != nil {
		t.Fatal(err)
	}
	verifiedID, err := humanVerifier.Verifier(&oidc.Config{ClientID: humanClient}).Verify(context.Background(), humanIDToken)
	if err != nil || verifiedID.Subject != humanSubject || verifiedID.Nonce != "identity-reference-nonce" || verifiedID.Issuer != issuer {
		t.Fatalf("human ID token did not verify: %v", err)
	}
	softwareToken := identityClientToken(t, issuer, softwareClient, softwareSecret, "ledger.read:product ledger.plan ledger.apply")
	serviceToken := identityClientToken(t, issuer, serviceClient, serviceSecret, "ledger.read:product ledger.plan")
	for _, token := range []string{humanToken, softwareToken, serviceToken} {
		waitIdentityTokenValidity(t, token)
	}

	// Provider protocol scope is necessary but cannot exceed the client grant.
	if status, body := identityClientTokenResponse(t, issuer, softwareClient, softwareSecret, "ledger.plan people.grant"); status != http.StatusBadRequest || !bytes.Contains(body, []byte("invalid_scope")) {
		t.Fatalf("provider allowed an out-of-grant scope: %d %s", status, body)
	}
	if status, body := identityClientTokenResponse(t, issuer, serviceClient, serviceSecret, "ledger.apply"); status != http.StatusBadRequest || !bytes.Contains(body, []byte("invalid_scope")) {
		t.Fatalf("service client obtained an unconfigured scope: %d %s", status, body)
	}

	authenticator := identityReferenceAuthenticator(t, people, tenant, ledgerID, issuer)
	server, service := identityReferenceServer(t, people, decisions, target, authenticator, tenant, ledgerID)
	defer server.Close()

	planned := make(map[string]domain.Plan)
	for name, item := range map[string]struct {
		token       string
		participant string
		node        string
	}{
		"human":    {humanToken, "person:garden-owner", "node:identity-reference-human"},
		"software": {softwareToken, "software:garden-agent", "node:identity-reference-software"},
		"service":  {serviceToken, "service:garden-worker", "node:identity-reference-service"},
	} {
		plan := identityPlan(t, server.URL, item.token, item.node)
		if plan.ActorID != item.participant {
			t.Fatalf("%s token impersonated %q instead of %q", name, plan.ActorID, item.participant)
		}
		planned[name] = plan
	}

	execute := governance.Grant{ID: "grant:identity-reference-execute", Subject: "software:garden-agent", Permission: "execute", TargetLedger: ledgerID, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(8 * time.Minute)}
	approve := governance.Grant{ID: "grant:identity-reference-approve", Subject: owner.Participant, Permission: "approve", TargetLedger: ledgerID, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(8 * time.Minute)}
	for _, grant := range []governance.Grant{execute, approve} {
		if _, err = governance.CreateGrant(verified, people, tenant, grant, func() time.Time { return now }); err != nil {
			t.Fatal(err)
		}
	}
	softwarePlan := planned["software"]
	if _, err = governance.Approve(verified, people, decisions, tenant, approve.ID, ledgerID, "approval:identity-reference-software", softwarePlan.ID, softwarePlan.Hash, "software:garden-agent", execute.ID, now.Add(3*time.Minute), func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	operation := identityApply(t, server.URL, softwareToken, softwarePlan, "approval:identity-reference-software", http.StatusOK)
	if operation.ActorID != "software:garden-agent" || operation.Authorization == nil || operation.Authorization.CredentialID != "binding:identity-reference-software" {
		t.Fatalf("software identity provenance missing: %+v", operation)
	}

	// Obtain a real sender-constrained token from the separate reference issuer,
	// then cross the actual Ledger authentication and Garden Gate boundaries.
	proofKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	endpointProof := integrationDPoPProof(t, proofKey, http.MethodPost, issuer+"/token", "", "", time.Now(), "reference-token-proof")
	tokenRequest := func() *http.Response {
		form := url.Values{"grant_type": {"client_credentials"}, "scope": {"ledger.plan ledger.apply"}}
		req, e := http.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
		if e != nil {
			t.Fatal(e)
		}
		req.SetBasicAuth(softwareClient, softwareSecret)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", endpointProof)
		res, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		return res
	}
	tokenResponse := tokenRequest()
	var bound struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if tokenResponse.StatusCode != http.StatusOK || json.NewDecoder(tokenResponse.Body).Decode(&bound) != nil || bound.AccessToken == "" || bound.TokenType != "DPoP" {
		tokenResponse.Body.Close()
		t.Fatal("bound token issuance failed")
	}
	tokenResponse.Body.Close()
	waitIdentityTokenValidity(t, bound.AccessToken)
	replayed := tokenRequest()
	replayed.Body.Close()
	if replayed.StatusCode != http.StatusBadRequest {
		t.Fatal("token endpoint proof replay accepted")
	}
	dpopAuthenticator, err := auth.NewDPoPAccessTokenAuthenticator(context.Background(), issuer, "garden-api", func(ctx context.Context, iss, subject string, at time.Time) (auth.ExternalIdentity, error) {
		return governance.ResolveIdentityBinding(ctx, people, tenant, iss, subject, ledgerID, at)
	}, store.NewDPoPReplayStore(target), nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	dpopServer, _ := identityReferenceServer(t, people, decisions, target, dpopAuthenticator, tenant, ledgerID)
	defer dpopServer.Close()
	postBound := func(path string, payload interface{}, jti string) *http.Response {
		data, e := json.Marshal(payload)
		if e != nil {
			t.Fatal(e)
		}
		endpoint := dpopServer.URL + path
		req, e := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(data))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Authorization", "DPoP "+bound.AccessToken)
		req.Header.Set("DPoP", integrationDPoPProof(t, proofKey, http.MethodPost, endpoint, bound.AccessToken, "", time.Now(), jti))
		req.Header.Set("Content-Type", "application/json")
		res, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		return res
	}
	plannedBound := postBound("/v1/ledgers/product/plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "node:reference-dpop", "title": "Reference DPoP"}}}}, "reference-plan-proof")
	var dpopPlan domain.Plan
	if plannedBound.StatusCode != http.StatusOK || json.NewDecoder(plannedBound.Body).Decode(&dpopPlan) != nil || dpopPlan.ActorID != "software:garden-agent" {
		plannedBound.Body.Close()
		t.Fatal("bound planning failed")
	}
	plannedBound.Body.Close()
	beforeDenied, err := target.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	deniedBound := postBound("/v1/ledgers/product/apply", map[string]string{"plan_id": dpopPlan.ID, "plan_hash": dpopPlan.Hash, "approval_id": "missing"}, "reference-denied-proof")
	deniedBound.Body.Close()
	if deniedBound.StatusCode == http.StatusOK {
		t.Fatal("DPoP manufactured authority")
	}
	afterDenied, err := target.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil || beforeDenied != afterDenied {
		t.Fatal("denied DPoP effect changed authoritative history")
	}
	if _, err = governance.Approve(verified, people, decisions, tenant, approve.ID, ledgerID, "approval:reference-dpop", dpopPlan.ID, dpopPlan.Hash, "software:garden-agent", execute.ID, now.Add(3*time.Minute), func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	allowedBound := postBound("/v1/ledgers/product/apply", map[string]string{"plan_id": dpopPlan.ID, "plan_hash": dpopPlan.Hash, "approval_id": "approval:reference-dpop"}, "reference-apply-proof")
	var boundOperation domain.Operation
	if allowedBound.StatusCode != http.StatusOK || json.NewDecoder(allowedBound.Body).Decode(&boundOperation) != nil || boundOperation.ActorID != "software:garden-agent" || boundOperation.Authorization == nil || boundOperation.Authorization.CredentialID != "binding:identity-reference-software" {
		allowedBound.Body.Close()
		t.Fatal("bound approved effect failed")
	}
	allowedBound.Body.Close()

	// Exercise the actual TypeScript participant CLI, with an independently
	// generated key and secret file. Tokens and proofs never appear in argv.
	clientDir := identityClientTempDir(t)
	keyFile := filepath.Join(clientDir, "participant.pem")
	secretFile := filepath.Join(clientDir, "client-secret")
	if err := os.WriteFile(secretFile, []byte(softwareSecret), 0600); err != nil {
		t.Fatal(err)
	}
	initClient := exec.Command("node", "dist/domains/product/cli.js", "dpop-init", keyFile)
	initClient.Dir = "../../components/registry"
	if output, e := initClient.CombinedOutput(); e != nil {
		t.Fatalf("participant key initialization failed: %v %s", e, output)
	}
	nonceKey := make([]byte, 32)
	if _, err := rand.Read(nonceKey); err != nil {
		t.Fatal(err)
	}
	nonces, err := auth.NewHMACDPoPNonceSource(nonceKey, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	clientAuthenticator, err := auth.NewDPoPAccessTokenAuthenticator(context.Background(), issuer, "garden-api", func(ctx context.Context, iss, subject string, at time.Time) (auth.ExternalIdentity, error) {
		return governance.ResolveIdentityBinding(ctx, people, tenant, iss, subject, ledgerID, at)
	}, store.NewDPoPReplayStore(target), nonces, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	clientServer, _ := identityReferenceServer(t, people, decisions, target, clientAuthenticator, tenant, ledgerID)
	defer clientServer.Close()
	clientEnv := append(os.Environ(), "GARDEN_TENANT="+tenant, "GARDEN_PRODUCT_API="+clientServer.URL, "GARDEN_PARTICIPANT_AUTH=oidc-dpop", "GARDEN_OIDC_ISSUER="+issuer, "GARDEN_OIDC_CLIENT_ID="+softwareClient, "GARDEN_OIDC_CLIENT_SECRET_FILE="+secretFile, "GARDEN_OIDC_DPOP_KEY="+keyFile, "GARDEN_OIDC_SCOPE=ledger.plan ledger.apply", "GARDEN_OIDC_SYNTHETIC_LOOPBACK=1")
	cli := func(input []byte, args ...string) ([]byte, error) {
		command := exec.Command("node", append([]string{"dist/domains/product/cli.js"}, args...)...)
		command.Dir = "../../components/registry"
		command.Env = clientEnv
		if input != nil {
			command.Stdin = bytes.NewReader(input)
		}
		return command.CombinedOutput()
	}
	cliIntent, _ := json.Marshal(map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "node:participant-dpop", "title": "Participant DPoP"}}}})
	cliPlanData, cliErr := cli(cliIntent, "plan")
	var cliPlan domain.Plan
	if cliErr != nil || json.Unmarshal(cliPlanData, &cliPlan) != nil || cliPlan.ActorID != "software:garden-agent" {
		t.Fatalf("participant DPoP planning failed: %v %s", cliErr, cliPlanData)
	}
	beforeCLI, err := target.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	if _, cliErr = cli(nil, "apply", cliPlan.ID, cliPlan.Hash, "missing"); cliErr == nil {
		t.Fatal("participant bypassed approval")
	}
	afterCLI, err := target.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil || beforeCLI != afterCLI {
		t.Fatal("denied participant changed authoritative history")
	}
	if _, err = governance.Approve(verified, people, decisions, tenant, approve.ID, ledgerID, "approval:participant-dpop", cliPlan.ID, cliPlan.Hash, "software:garden-agent", execute.ID, now.Add(3*time.Minute), func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	cliOperationData, cliErr := cli(nil, "apply", cliPlan.ID, cliPlan.Hash, "approval:participant-dpop")
	var cliOperation domain.Operation
	if cliErr != nil || json.Unmarshal(cliOperationData, &cliOperation) != nil || cliOperation.Authorization == nil || cliOperation.Authorization.CredentialID != "binding:identity-reference-software" {
		t.Fatalf("participant approved effect failed: %v %s", cliErr, cliOperationData)
	}

	// Run the real Product Ledger as a separate process, using its own durable
	// database identity and mandatory validator. The issuer, participant CLI,
	// Ledger and PostgreSQL are independent processes in this fixture.
	_, productDSN := database(t)
	product := open(productDSN)
	if err = ledgeridentity.BindNew(verified, product, ledgeridentity.Identity{Tenant: tenant, Ledger: ledgerID, Validator: productledger.ValidatorID}, now); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(clientDir, "garden-product-ledger")
	build := exec.Command("go", "build", "-o", bin, "./cmd/garden-ledger")
	build.Dir = "../.."
	if output, e := build.CombinedOutput(); e != nil {
		t.Fatalf("build Product Ledger: %v %s", e, output)
	}
	runtimeDir := filepath.Join(clientDir, "participant-runtime")
	secondRuntimeDir := filepath.Join(clientDir, "second-runtime")
	secondKeyFile := filepath.Join(clientDir, "second-participant.pem")
	secondSecretFile := filepath.Join(clientDir, "second-secret")
	if err = os.WriteFile(secondSecretFile, []byte(serviceSecret), 0600); err != nil {
		t.Fatal(err)
	}
	secondInit := exec.Command("node", "dist/domains/product/cli.js", "dpop-init", secondKeyFile)
	secondInit.Dir = "../../components/registry"
	if output, e := secondInit.CombinedOutput(); e != nil {
		t.Fatalf("second participant key: %v %s", e, output)
	}
	for _, connection := range []governance.Connection{
		{ID: "connection:software", Participant: "software:garden-agent", TargetLedger: ledgerID, Purpose: "synthetic-development", Actions: []string{"read", "plan", "apply"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)},
		{ID: "connection:service", Participant: "service:garden-worker", TargetLedger: ledgerID, Purpose: "synthetic-development", Actions: []string{"read", "plan"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)},
	} {
		if _, err = governance.ManageConnection(verified, people, tenant, manager, "issue", connection, func() time.Time { return now }); err != nil {
			t.Fatal(err)
		}
	}
	for iteration := 0; iteration < 2; iteration++ {
		child := exec.Command(bin)
		child.Env = append(os.Environ(), "GARDEN_TARGET_DSN="+productDSN, "GARDEN_PEOPLE_DSN="+peopleDSN, "GARDEN_DECISION_DSN="+decisionsDSN, "GARDEN_TENANT="+tenant, "GARDEN_LEDGER_ID=product", "GARDEN_AUTH_MODE=oidc", "GARDEN_DPOP_REQUIRED=1", "GARDEN_DPOP_NONCE_REQUIRED=1", "GARDEN_CONNECTION_REQUIRED=1", "GARDEN_ISSUER="+issuer, "GARDEN_AUDIENCE=garden-api", "GARDEN_BIND=127.0.0.1:0")
		pipe, e := child.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		var stderr bytes.Buffer
		child.Stderr = &stderr
		if e = child.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() {
			if child.ProcessState == nil {
				_ = child.Process.Kill()
				_ = child.Wait()
			}
		})
		line, e := bufio.NewReader(pipe).ReadString('\n')
		if e != nil {
			_ = child.Wait()
			t.Fatalf("Product Ledger startup: %v %s", e, stderr.String())
		}
		address := "http://" + strings.TrimSpace(strings.TrimPrefix(line, "listening "))
		connectionID := "connection:software"
		standalone := func(input []byte, args ...string) ([]byte, error) {
			command := exec.Command("node", append([]string{"dist/domains/product/cli.js"}, args...)...)
			command.Dir = "../../components/registry"
			for _, entry := range clientEnv {
				if !strings.HasPrefix(entry, "GARDEN_PRODUCT_API=") && !strings.HasPrefix(entry, "GARDEN_OIDC_SCOPE=") {
					command.Env = append(command.Env, entry)
				}
			}
			command.Env = append(command.Env, "GARDEN_PRODUCT_API="+address, "GARDEN_OIDC_SCOPE=ledger.read:product ledger.plan ledger.apply", "GARDEN_PARTICIPANT_STATE_DIR="+runtimeDir, "GARDEN_PARTICIPANT_CACHE_ID=synthetic-software", "GARDEN_CONNECTION_ID="+connectionID, "GARDEN_CONNECTION_PURPOSE=synthetic-development")
			if input != nil {
				command.Stdin = bytes.NewReader(input)
			}
			return command.CombinedOutput()
		}
		secondParticipant := func(commandName string) ([]byte, error) {
			command := exec.Command("node", "dist/domains/product/cli.js", commandName, "product:standalone")
			command.Dir = "../../components/registry"
			for _, entry := range clientEnv {
				if !strings.HasPrefix(entry, "GARDEN_PRODUCT_API=") && !strings.HasPrefix(entry, "GARDEN_OIDC_SCOPE=") && !strings.HasPrefix(entry, "GARDEN_OIDC_CLIENT_ID=") && !strings.HasPrefix(entry, "GARDEN_OIDC_CLIENT_SECRET_FILE=") && !strings.HasPrefix(entry, "GARDEN_OIDC_DPOP_KEY=") {
					command.Env = append(command.Env, entry)
				}
			}
			command.Env = append(command.Env, "GARDEN_PRODUCT_API="+address, "GARDEN_OIDC_SCOPE=ledger.read:product ledger.plan", "GARDEN_OIDC_CLIENT_ID="+serviceClient, "GARDEN_OIDC_CLIENT_SECRET_FILE="+secondSecretFile, "GARDEN_OIDC_DPOP_KEY="+secondKeyFile, "GARDEN_PARTICIPANT_STATE_DIR="+secondRuntimeDir, "GARDEN_PARTICIPANT_CACHE_ID=synthetic-service", "GARDEN_CONNECTION_ID=connection:service", "GARDEN_CONNECTION_PURPOSE=synthetic-development")
			return command.CombinedOutput()
		}
		if iteration == 0 {
			intent := func(id string, data map[string]interface{}) []byte {
				b, _ := json.Marshal(map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": "Synthetic Product", "meta": map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "product", "data": data}}}}})
				return b
			}
			for _, test := range []struct {
				id, approval string
				data         map[string]interface{}
				valid        bool
			}{
				{"product:invalid", "approval:standalone-invalid", map[string]interface{}{"description": "Missing purpose"}, false},
				{"product:standalone", "approval:standalone-valid", map[string]interface{}{"description": "Synthetic fixture", "purpose": "Verify independent process"}, true},
			} {
				result, e := standalone(intent(test.id, test.data), "plan")
				var p domain.Plan
				if e != nil || json.Unmarshal(result, &p) != nil {
					t.Fatalf("standalone plan: %v %s", e, result)
				}
				before, e := product.ResolveAsOf(context.Background(), domain.AsOf{})
				if e != nil {
					t.Fatal(e)
				}
				if _, e = standalone(nil, "apply", p.ID, p.Hash, "missing"); e == nil {
					t.Fatal("standalone Ledger accepted missing approval")
				}
				if _, e = governance.Approve(verified, people, decisions, tenant, approve.ID, ledgerID, test.approval, p.ID, p.Hash, "software:garden-agent", execute.ID, now.Add(3*time.Minute), func() time.Time { return now }); e != nil {
					t.Fatal(e)
				}
				result, e = standalone(nil, "apply", p.ID, p.Hash, test.approval)
				if test.valid && e != nil {
					t.Fatalf("standalone valid effect: %v %s", e, result)
				}
				if test.valid {
					var operation domain.Operation
					if json.Unmarshal(result, &operation) != nil || operation.Authorization == nil || operation.Authorization.ConnectionID != "connection:software" || operation.Authorization.ConnectionPurpose != "synthetic-development" || operation.Authorization.ConnectionPosition == 0 {
						t.Fatalf("connection provenance missing: %s", result)
					}
				}
				if !test.valid && e == nil {
					t.Fatal("standalone Ledger accepted invalid Product")
				}
				after, e := product.ResolveAsOf(context.Background(), domain.AsOf{})
				if e != nil || (!test.valid && after != before) || (test.valid && after <= before) {
					t.Fatal("standalone effect history incorrect")
				}
			}
		} else {
			result, e := standalone(nil, "tree", "product:standalone")
			if e != nil || !bytes.Contains(result, []byte("Synthetic Product")) {
				t.Fatalf("restarted Product history: %v %s", e, result)
			}
		}
		result, e := standalone(nil, "runtime-refresh", "product:standalone")
		if e != nil || !bytes.Contains(result, []byte(`"state":"fresh"`)) || !bytes.Contains(result, []byte(`"authoritative":false`)) {
			t.Fatalf("standalone participant refresh: %v %s", e, result)
		}
		result, e = secondParticipant("runtime-refresh")
		if e != nil || !bytes.Contains(result, []byte(`"state":"fresh"`)) || !bytes.Contains(result, []byte(`"authoritative":false`)) {
			t.Fatalf("second participant refresh: %v %s", e, result)
		}
		if iteration == 0 {
			connectionID = "connection:service"
			result, e = standalone(nil, "runtime-refresh", "product:standalone")
			if e != nil || !bytes.Contains(result, []byte(`"state":"restricted"`)) || !bytes.Contains(result, []byte(`"context":null`)) {
				t.Fatalf("impersonated connection accepted: %v %s", e, result)
			}
			connectionID = "connection:software"
			result, e = standalone(nil, "runtime-refresh", "product:standalone")
			if e != nil || !bytes.Contains(result, []byte(`"state":"fresh"`)) {
				t.Fatalf("authorized connection refresh: %v %s", e, result)
			}
			if e = os.WriteFile(secretFile, []byte("incorrect-synthetic-secret"), 0600); e != nil {
				t.Fatal(e)
			}
			result, e = standalone(nil, "runtime-refresh", "product:standalone")
			if e != nil || !bytes.Contains(result, []byte(`"state":"restricted"`)) || !bytes.Contains(result, []byte(`"context":null`)) {
				t.Fatalf("issuer denial did not withhold context: %v %s", e, result)
			}
			if e = os.WriteFile(secretFile, []byte(softwareSecret), 0600); e != nil {
				t.Fatal(e)
			}
			result, e = standalone(nil, "runtime-refresh", "product:standalone")
			if e != nil || !bytes.Contains(result, []byte(`"state":"fresh"`)) {
				t.Fatalf("reauthorized participant refresh: %v %s", e, result)
			}
		}
		if e = child.Process.Kill(); e != nil {
			t.Fatal(e)
		}
		_ = child.Wait()
		result, e = standalone(nil, "runtime-refresh", "product:standalone")
		if e != nil || !bytes.Contains(result, []byte(`"state":"stale"`)) || !bytes.Contains(result, []byte(`"authoritative":false`)) {
			t.Fatalf("standalone participant offline context: %v %s", e, result)
		}
		result, e = secondParticipant("runtime-show")
		if e != nil || !bytes.Contains(result, []byte(`"state":"stale"`)) || !bytes.Contains(result, []byte(`"authoritative":false`)) {
			t.Fatalf("second participant offline context: %v %s", e, result)
		}
		// Discovery failure must not prevent opening retained local context.
		// The random service address just stopped above is also an unavailable
		// loopback issuer, without assuming any fixed port is unused.
		offline := exec.Command("node", "dist/domains/product/cli.js", "runtime-refresh", "product:standalone")
		offline.Dir = "../../components/registry"
		for _, entry := range clientEnv {
			if !strings.HasPrefix(entry, "GARDEN_OIDC_ISSUER=") && !strings.HasPrefix(entry, "GARDEN_PRODUCT_API=") {
				offline.Env = append(offline.Env, entry)
			}
		}
		offline.Env = append(offline.Env, "GARDEN_OIDC_ISSUER="+address, "GARDEN_PRODUCT_API="+address, "GARDEN_PARTICIPANT_STATE_DIR="+runtimeDir, "GARDEN_PARTICIPANT_CACHE_ID=synthetic-software")
		result, e = offline.CombinedOutput()
		if e != nil || !bytes.Contains(result, []byte(`"state":"stale"`)) || !bytes.Contains(result, []byte(`"authoritative":false`)) {
			t.Fatalf("participant context when issuer unavailable: %v %s", e, result)
		}
	}
	if os.Getenv("GARDEN_TEST_SEPARATE_COMPOSE") == "1" {
		exerciseSeparateCompose(t, separateComposeInput{tenant: tenant, issuer: issuer, peopleDSN: peopleDSN, decisionDSN: decisionsDSN, productDSN: productDSN, clientID: softwareClient, clientSecret: softwareSecret, tempDir: clientDir, people: people, decisions: decisions, product: product, owner: verified, approveGrant: approve.ID, executeGrant: execute.ID, managerGrant: manager, softwareSubject: softwareSubject, now: now})
	}
	if err := os.Chmod(secretFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, cliErr = cli(cliIntent, "plan"); cliErr == nil {
		t.Fatal("unsafe client secret permissions accepted")
	}
	if err := os.Chmod(secretFile, 0600); err != nil {
		t.Fatal(err)
	}

	stalePlan := identityPlan(t, server.URL, softwareToken, "node:identity-reference-stale")
	if _, err = governance.Approve(verified, people, decisions, tenant, approve.ID, ledgerID, "approval:identity-reference-stale", stalePlan.ID, stalePlan.Hash, "software:garden-agent", execute.ID, now.Add(3*time.Minute), func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	staleContext, err := identityAuthenticateRequest(authenticator, softwareToken, http.MethodPost, "https://garden.example/v1/ledgers/product/apply")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = governance.ManageIdentityBinding(verified, people, tenant, manager, ledgerID, "revoke", bindings[1], func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	if _, cliErr = cli(cliIntent, "plan"); cliErr == nil {
		t.Fatal("participant DPoP client accepted revoked identity binding")
	}
	before, err := target.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Apply(staleContext, kernel.ApplyRequest{ActorID: "software:garden-agent", PlanID: stalePlan.ID, PlanHash: stalePlan.Hash, ResolutionID: "approval:identity-reference-stale"}); err == nil {
		t.Fatal("previously authenticated revoked identity applied at the effect boundary")
	}
	identityApply(t, server.URL, softwareToken, stalePlan, "approval:identity-reference-stale", http.StatusForbidden)
	after, err := target.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("denied identity effect changed history: %d -> %d", before, after)
	}

	restartIdentityProvider(t, restartContainer, issuer)
	if plan := identityPlan(t, server.URL, humanToken, "node:identity-reference-after-provider-restart"); plan.ActorID != "person:garden-owner" {
		t.Fatalf("pre-restart human token lost identity: %+v", plan)
	}
	serviceToken = identityClientToken(t, issuer, serviceClient, serviceSecret, "ledger.read:product ledger.plan")
	waitIdentityTokenValidity(t, serviceToken)
	if plan := identityPlan(t, server.URL, serviceToken, "node:identity-reference-after-provider-restart"); plan.ActorID != "service:garden-worker" {
		t.Fatalf("post-restart service token lost identity: %+v", plan)
	}

	server.Close()
	reopenedPeople, reopenedDecisions, reopenedTarget := open(peopleDSN), open(decisionsDSN), open(targetDSN)
	restartedAuthenticator := identityReferenceAuthenticator(t, reopenedPeople, tenant, ledgerID, issuer)
	restartedServer, _ := identityReferenceServer(t, reopenedPeople, reopenedDecisions, reopenedTarget, restartedAuthenticator, tenant, ledgerID)
	defer restartedServer.Close()
	if plan := identityPlan(t, restartedServer.URL, humanToken, "node:identity-reference-after-ledger-restart"); plan.ActorID != "person:garden-owner" {
		t.Fatalf("restarted Ledger did not retain governed identity: %+v", plan)
	}
}

func requiredIdentityEnv(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s required", name)
	}
	return value
}

// Remove only the private, uniquely created fixture directory after checking
// its canonical location, owner, non-symlink identity and session marker.
func identityClientTempDir(t *testing.T) string {
	t.Helper()
	base, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "garden-identity-client-")
	if err != nil {
		t.Fatal(err)
	}
	markerBytes := make([]byte, 24)
	if _, err = rand.Read(markerBytes); err != nil {
		t.Fatal(err)
	}
	marker := base64.RawURLEncoding.EncodeToString(markerBytes)
	if err = os.WriteFile(filepath.Join(dir, ".garden-session-marker"), []byte(marker), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		info, statErr := os.Lstat(dir)
		canonical, pathErr := filepath.EvalSymlinks(dir)
		if statErr != nil || pathErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || canonical != dir || filepath.Dir(dir) != base {
			t.Error("unsafe fixture cleanup refused")
			return
		}
		owner := reflect.ValueOf(info.Sys())
		if owner.Kind() == reflect.Pointer {
			owner = owner.Elem()
		}
		if !owner.IsValid() || owner.Kind() != reflect.Struct {
			t.Error("fixture owner unavailable; retained")
			return
		}
		uid := owner.FieldByName("Uid")
		if !uid.IsValid() || !uid.CanUint() || uid.Uint() != uint64(os.Getuid()) {
			t.Error("fixture owner mismatch; retained")
			return
		}
		markerPath := filepath.Join(dir, ".garden-session-marker")
		markerInfo, markerErr := os.Lstat(markerPath)
		data, readErr := os.ReadFile(markerPath)
		if markerErr != nil || readErr != nil || !markerInfo.Mode().IsRegular() || string(data) != marker {
			t.Error("fixture marker mismatch; retained")
			return
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("fixture cleanup failed: %v", err)
		}
	})
	return dir
}

func identityReferenceAuthenticator(t *testing.T, people *store.PostgresStore, tenant, ledgerID, issuer string) *auth.OIDCAccessTokenAuthenticator {
	t.Helper()
	authenticator, err := auth.NewOIDCAccessTokenAuthenticator(context.Background(), issuer, "garden-api", func(ctx context.Context, tokenIssuer, subject string, at time.Time) (auth.ExternalIdentity, error) {
		return governance.ResolveIdentityBinding(ctx, people, tenant, tokenIssuer, subject, ledgerID, at)
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return authenticator
}

func identityReferenceServer(t *testing.T, people, decisions, target *store.PostgresStore, authenticator *auth.OIDCAccessTokenAuthenticator, tenant, ledgerID string) (*httptest.Server, kernel.Service) {
	t.Helper()
	sources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: ledgerID, Now: time.Now}
	gate := gardengate.PrincipalGate{Tenant: tenant, Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: time.Now}, CheckCredential: func(ctx context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(ctx, people, p, ledgerID, at)
	}}
	service := kernel.NewService(target, planner.NewPlanner(target, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize)
	server := httptest.NewServer(api.Server{Verifier: authenticator, Ledgers: map[string]api.Ledger{ledgerID: {Service: service, Store: target, Tenant: tenant}}})
	return server, service
}

func identityAuthenticateRequest(authenticator *auth.OIDCAccessTokenAuthenticator, token, method, target string) (context.Context, error) {
	request := httptest.NewRequest(method, target, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	return authenticator.AuthenticateRequest(request, "ledger.apply")
}

func identityPlan(t *testing.T, baseURL, token, node string) domain.Plan {
	t.Helper()
	body, err := json.Marshal(map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": node, "title": "Identity reference change"}}}})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, baseURL+"/v1/ledgers/product/plan", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("identity plan failed: %d %s", response.StatusCode, data)
	}
	var plan domain.Plan
	if json.Unmarshal(data, &plan) != nil || plan.ID == "" {
		t.Fatalf("invalid identity plan: %s", data)
	}
	return plan
}

func identityApply(t *testing.T, baseURL, token string, plan domain.Plan, approval string, expectedStatus int) domain.Operation {
	t.Helper()
	body, err := json.Marshal(map[string]string{"plan_id": plan.ID, "plan_hash": plan.Hash, "approval_id": approval})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, baseURL+"/v1/ledgers/product/apply", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil || response.StatusCode != expectedStatus {
		t.Fatalf("identity apply returned %d, wanted %d: %s", response.StatusCode, expectedStatus, data)
	}
	if expectedStatus != http.StatusOK {
		return domain.Operation{}
	}
	var operation domain.Operation
	if json.Unmarshal(data, &operation) != nil {
		t.Fatalf("invalid apply response: %s", data)
	}
	return operation
}

func identityHumanToken(t *testing.T, issuer, clientID, redirectURI, username, password, scope string) (string, string) {
	t.Helper()
	verifierBytes := make([]byte, 32)
	if _, err := rand.Read(verifierBytes); err != nil {
		t.Fatal(err)
	}
	verifier := base64.RawURLEncoding.EncodeToString(verifierBytes)
	digest := sha256.Sum256([]byte(verifier))
	form := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {scope},
		"state":                 {"identity-reference-state"},
		"nonce":                 {"identity-reference-nonce"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(digest[:])},
		"code_challenge_method": {"S256"},
		"username":              {username},
		"password":              {password},
	}
	authorizeClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := authorizeClient.PostForm(issuer+"/authorize", form)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		data, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		t.Fatalf("human authorization failed: %d %s", response.StatusCode, data)
	}
	location, err := url.Parse(response.Header.Get("Location"))
	if err != nil || location.Query().Get("state") != "identity-reference-state" || location.Query().Get("code") == "" {
		t.Fatalf("invalid human authorization redirect: %v", err)
	}
	tokenForm := url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {location.Query().Get("code")}, "redirect_uri": {redirectURI}, "code_verifier": {verifier}}
	tokenResponse, err := http.PostForm(issuer+"/token", tokenForm)
	if err != nil {
		t.Fatal(err)
	}
	defer tokenResponse.Body.Close()
	data, err := io.ReadAll(io.LimitReader(tokenResponse.Body, 1<<20))
	if err != nil || tokenResponse.StatusCode != http.StatusOK {
		t.Fatalf("human token exchange failed: %d %s", tokenResponse.StatusCode, data)
	}
	var result struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	if json.Unmarshal(data, &result) != nil || result.AccessToken == "" || result.IDToken == "" {
		t.Fatalf("invalid human token response: %s", data)
	}
	return result.AccessToken, result.IDToken
}

func identityClientToken(t *testing.T, issuer, clientID, secret, scope string) string {
	t.Helper()
	status, body := identityClientTokenResponse(t, issuer, clientID, secret, scope)
	if status != http.StatusOK {
		t.Fatalf("client credentials token failed: %d %s", status, body)
	}
	var result struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(body, &result) != nil || result.AccessToken == "" {
		t.Fatalf("invalid client credentials token: %s", body)
	}
	return result.AccessToken
}

// The synthetic issuer can run in a VM whose clock is slightly ahead of the
// host. Use unverified claims only to wait, never to authenticate a token.
func waitIdentityTokenValidity(t *testing.T, token string) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("invalid token format")
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal("invalid token payload")
	}
	var claims struct {
		NotBefore int64 `json:"nbf"`
	}
	if json.Unmarshal(data, &claims) != nil || claims.NotBefore == 0 {
		t.Fatal("invalid token validity")
	}
	wait := time.Until(time.Unix(claims.NotBefore, 0))
	if wait > 5*time.Second {
		t.Fatal("issuer clock too far ahead")
	}
	if wait > 0 {
		time.Sleep(wait + 10*time.Millisecond)
	}
}

func identityClientTokenResponse(t *testing.T, issuer, clientID, secret, scope string) (int, []byte) {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}
	request, err := http.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(clientID, secret)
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

func restartIdentityProvider(t *testing.T, container, issuer string) {
	t.Helper()
	output, err := exec.Command("docker", "restart", container).CombinedOutput()
	if err != nil {
		t.Fatalf("identity provider restart failed: %v %s", err, output)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		response, requestErr := http.Get(issuer + "/.well-known/openid-configuration")
		if requestErr == nil {
			data, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
			response.Body.Close()
			if response.StatusCode == http.StatusOK && bytes.Contains(data, []byte(fmt.Sprintf(`"issuer":%q`, issuer))) {
				return
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal("identity provider did not recover after restart")
}
