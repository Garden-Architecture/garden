package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/gardengate"
	"garden.local/architecture/internal/genesis"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/history"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/organisationledger"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
)

// This is deliberately bounded: it establishes an Organisation Ledger in an
// isolated database and exercises actual authentication, People/Decision
// authority, Gate, HTTP planning, atomic application and historic reads.
func TestOrganisationGovernedHistory(t *testing.T) {
	_, pd := database(t)
	_, dd := database(t)
	_, od := database(t)
	_, td := database(t)
	open := func(dsn string) *store.PostgresStore {
		t.Helper()
		s, err := store.NewPostgresStore(dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	people, decisions, org, product := open(pd), open(dd), open(od), open(td)
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier := auth.Verifier{PublicKey: pub, Issuer: "issuer", Audience: "garden", Now: clock}
	owner := auth.Principal{Subject: "person:owner", Participant: "person:owner", Tenant: "tenant", Issuer: "issuer", Audience: "garden", Scopes: []string{"garden.genesis", "people.grant", "decision.approve"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix()}
	ownerToken, err := auth.SignEd25519(owner, priv)
	if err != nil {
		t.Fatal(err)
	}
	ownerCtx, err := verifier.Authenticate(context.Background(), ownerToken, "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := genesis.Establish(ownerCtx, people, genesis.Spec{TenantID: "tenant", LedgerID: "people", OwnerID: owner.Participant, AuthorityUntil: now.Add(time.Hour)}, clock); err != nil {
		t.Fatal(err)
	}
	if err := ledgeridentity.BindNew(ownerCtx, org, ledgeridentity.Identity{Tenant: "tenant", Ledger: "organisation", Validator: organisationledger.ValidatorID}, now); err != nil {
		t.Fatal(err)
	}
	grant := func(id, subject, permission string) {
		t.Helper()
		_, err := governance.CreateGrant(ownerCtx, people, "tenant", governance.Grant{ID: id, Subject: subject, Permission: permission, TargetLedger: "organisation", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}, clock)
		if err != nil {
			t.Fatal(err)
		}
	}
	grant("grant:manager", owner.Participant, "manage")
	grant("grant:approver", owner.Participant, "approve")
	grant("grant:executor", "person:author", "execute")
	grant("grant:observer", "person:author", "observe")
	grant("grant:independent-reader", "person:reader", "observe")
	actor := auth.Principal{Subject: "person:author", Participant: "person:author", Tenant: "tenant", Issuer: "issuer", Audience: "garden", CredentialID: "credential:author", Scopes: []string{"ledger.plan", "ledger.apply", "ledger.read:organisation"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	credential := governance.Credential{ID: actor.CredentialID, Subject: actor.Subject, Participant: actor.Participant, Issuer: actor.Issuer, Audience: actor.Audience, AllowedScopes: actor.Scopes, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	if _, err := governance.ManageCredential(ownerCtx, people, "tenant", "grant:manager", "organisation", "issue", credential, clock); err != nil {
		t.Fatal(err)
	}
	reader := auth.Principal{Subject: "person:reader", Participant: "person:reader", Tenant: "tenant", Issuer: "issuer", Audience: "garden", CredentialID: "credential:reader", Scopes: []string{"ledger.read:organisation"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	readerCredential := governance.Credential{ID: reader.CredentialID, Subject: reader.Subject, Participant: reader.Participant, Issuer: reader.Issuer, Audience: reader.Audience, AllowedScopes: reader.Scopes, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	if _, err := governance.ManageCredential(ownerCtx, people, "tenant", "grant:manager", "organisation", "issue", readerCredential, clock); err != nil {
		t.Fatal(err)
	}
	readerToken, err := auth.SignEd25519(reader, priv)
	if err != nil {
		t.Fatal(err)
	}
	actorToken, err := auth.SignEd25519(actor, priv)
	if err != nil {
		t.Fatal(err)
	}
	sources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: "organisation", Now: clock}
	gate := gardengate.PrincipalGate{Tenant: "tenant", Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: clock}, CheckCredential: func(ctx context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(ctx, people, p, "organisation", at)
	}}
	svc := kernel.NewServiceWithValidators(org, planner.NewPlanner(org, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize, map[string]kernel.ValidateEffect{organisationledger.ValidatorID: organisationledger.Validator("tenant")})
	orgVerifier := verifier
	orgVerifier.CheckCredential = func(ctx context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(ctx, people, p, "organisation", at)
	}
	contextService := &history.ContextService{Tenant: "tenant", Ledger: "organisation", Store: org, Authorize: func(ctx context.Context, p auth.Principal, authority, purpose, root, selector string) (bool, error) {
		if authority != "grant:observer" || purpose != "organisation-navigation" || (root != "catalog:relationship" && root != "catalog:organisation-goal") {
			return false, nil
		}
		return governance.CheckGrant(ctx, people, authority, p.Participant, "observe", "organisation", clock())
	}}
	lifecycle := gardengate.LifecycleGate{Tenant: "tenant", Now: clock, Policy: gardengate.LedgerLifecyclePolicy{Ledger: org, People: people, Approval: gardengate.Gate{Approvals: sources, Authority: sources, Now: clock}, Tenant: "tenant", Target: "organisation", Purpose: "organisation-recovery", PolicyRef: "garden.organisation.lifecycle.bounded.v1", CheckCredential: orgVerifier.CheckCredential}}
	server := httptest.NewServer(api.Server{Verifier: orgVerifier, Ledgers: map[string]api.Ledger{"organisation": {Service: svc, Store: org, Tenant: "tenant"}}, ContextHistory: contextService, Lifecycle: &lifecycle, PlanOutcome: true})
	defer server.Close()
	request := func(method, path string, body interface{}, token string) (int, map[string]interface{}) {
		t.Helper()
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req, err := http.NewRequest(method, server.URL+"/v1/ledgers/organisation/"+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var value map[string]interface{}
		_ = json.NewDecoder(resp.Body).Decode(&value)
		return resp.StatusCode, value
	}
	if status, _ := request("GET", "node?id=goal%3Aa", nil, ""); status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated read: %d", status)
	}
	meta := func(kind string, data map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"ledger_id": "organisation", "resource_type": kind, "schema_version": "1.0.0", "data": data}
	}
	create := []domain.Intent{
		{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "organisation:one", "title": "Organisation", "meta": meta("organisation", map[string]interface{}{"purpose": "Synthetic test"})}},
		{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "goal:a", "title": "Goal A", "meta": meta("organisation-goal", map[string]interface{}{"outcome": "Test an outcome"})}},
		{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "relation:a", "title": "Expectation", "meta": meta("relationship", map[string]interface{}{"type": "expects-product", "from": map[string]interface{}{"tenant": "tenant", "ledger": "organisation", "id": "goal:a"}, "to": map[string]interface{}{"tenant": "independent", "ledger": "product", "id": "product:unavailable"}})}},
	}
	apply := func(intents []domain.Intent, approval string) (string, string) {
		t.Helper()
		status, value := request("POST", "plan", map[string]interface{}{"intents": intents}, actorToken)
		if status != 200 {
			t.Fatalf("plan: %d %v", status, value)
		}
		id, _ := value["id"].(string)
		hash, _ := value["hash"].(string)
		if id == "" || hash == "" {
			t.Fatal("missing Plan identity")
		}
		if status, _ = request("POST", "apply", map[string]string{"plan_id": id, "plan_hash": hash, "approval_id": approval}, actorToken); status == 200 {
			t.Fatal("unapproved effect accepted")
		}
		if _, err := governance.Approve(ownerCtx, people, decisions, "tenant", "grant:approver", "organisation", approval, id, hash, actor.Participant, "grant:executor", now.Add(time.Minute), clock); err != nil {
			t.Fatal(err)
		}
		if status, value = request("POST", "apply", map[string]string{"plan_id": id, "plan_hash": hash, "approval_id": approval}, actorToken); status != 200 {
			t.Fatalf("apply: %d %v", status, value)
		}
		return id, hash
	}
	id, _ := apply(create, "approval:create")
	if os.Getenv("GA_ORGANISATION_PROCESS") == "1" {
		// Run the actual service binary against these independently provisioned
		// stores, and reconstruct its context after a process restart.
		dir, e := os.MkdirTemp("", "garden-org-service-test-")
		if e != nil {
			t.Fatal(e)
		}
		// The uniquely named synthetic build directory is retained.
		bin := filepath.Join(dir, "garden-ledger")
		build := exec.Command("go", "build", "-o", bin, "./cmd/garden-ledger")
		build.Dir = "../.."
		if out, e := build.CombinedOutput(); e != nil {
			t.Fatalf("service build: %v %s", e, out)
		}
		for iteration := 0; iteration < 2; iteration++ {
			c := exec.Command(bin)
			c.Env = append(os.Environ(), "GARDEN_TARGET_DSN="+od, "GARDEN_PEOPLE_DSN="+pd, "GARDEN_DECISION_DSN="+dd, "GARDEN_TENANT=tenant", "GARDEN_LEDGER_ID=organisation", "GARDEN_ISSUER=issuer", "GARDEN_AUDIENCE=garden", "GARDEN_AUTH_ED25519_PUBLIC_BASE64="+base64.StdEncoding.EncodeToString(pub), "GARDEN_CONTEXT_DISCOVERY=1", "GARDEN_BIND=127.0.0.1:0")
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
			base := "http://" + strings.TrimSpace(strings.TrimPrefix(line, "listening "))
			req, e := http.NewRequest("GET", base+"/v1/ledgers/organisation/node?id=goal%3Aa", nil)
			if e != nil {
				t.Fatal(e)
			}
			req.Header.Set("Authorization", "Bearer "+actorToken)
			response, e := http.DefaultClient.Do(req)
			if e != nil {
				t.Fatal(e)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusOK {
				t.Fatalf("service read after start %d: %d", iteration, response.StatusCode)
			}
			query, _ := json.Marshal(map[string]interface{}{"kind": "organisation-goal", "authority": "grant:observer", "purpose": "organisation-navigation", "limit": 10})
			req, e = http.NewRequest("POST", base+"/v1/ledgers/organisation/context-records", bytes.NewReader(query))
			if e != nil {
				t.Fatal(e)
			}
			req.Header.Set("Authorization", "Bearer "+actorToken)
			response, e = http.DefaultClient.Do(req)
			if e != nil {
				t.Fatal(e)
			}
			var discovered map[string]interface{}
			_ = json.NewDecoder(response.Body).Decode(&discovered)
			response.Body.Close()
			nodes, _ := discovered["nodes"].([]interface{})
			if response.StatusCode != http.StatusOK || len(nodes) != 1 {
				t.Fatalf("service discovery after start %d: %d %v", iteration, response.StatusCode, discovered)
			}
			if e = c.Process.Signal(syscall.SIGTERM); e != nil {
				t.Fatal(e)
			}
			if e = c.Wait(); e != nil {
				t.Fatalf("service shutdown: %v %s", e, stderr.String())
			}
		}
	}
	if status, value := request("GET", "operation?plan_id="+url.QueryEscape(id), nil, actorToken); status != 200 || value["plan_id"] != id {
		t.Fatalf("receipt: %d %v", status, value)
	}
	if status, value := request("GET", "node?id=relation%3Aa&position=1", nil, actorToken); status != 200 || value["position"] != float64(1) {
		t.Fatalf("historic relationship: %d %v", status, value)
	}
	statusPending, pending := request("POST", "plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "goal:pending", "title": "Pending Goal", "meta": meta("organisation-goal", map[string]interface{}{"outcome": "Never applied"})}}}}, actorToken)
	if statusPending != 200 {
		t.Fatalf("pending Plan: %d %v", statusPending, pending)
	}
	pendingID, _ := pending["id"].(string)
	pendingHash, _ := pending["hash"].(string)
	if _, err := governance.Approve(ownerCtx, people, decisions, "tenant", "grant:approver", "organisation", "approval:pending", pendingID, pendingHash, actor.Participant, "grant:executor", now.Add(time.Minute), clock); err != nil {
		t.Fatal(err)
	}
	committedHash := ""
	{
		tx, err := org.OpenTx(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		plan, err := tx.GetPlan(context.Background(), id)
		tx.Rollback()
		if err != nil {
			t.Fatal(err)
		}
		committedHash = plan.Hash
	}
	recovery := gardengate.LifecycleRequest{Actor: reader.Participant, Tenant: "tenant", Action: gardengate.Reconcile, Target: "organisation", Purpose: "organisation-recovery", PlanID: id, PlanHash: committedHash, Authority: "grant:independent-reader"}
	if status, value := request("POST", "plan-outcome", recovery, readerToken); status != 200 || value["state"] != "committed" {
		t.Fatalf("independent committed recovery: %d %v", status, value)
	}
	denied := recovery
	denied.Authority = "grant:executor"
	if status, _ := request("POST", "plan-outcome", denied, readerToken); status != http.StatusForbidden {
		t.Fatalf("recovery without observe grant: %d", status)
	}
	query := map[string]interface{}{"kind": "relationship", "direction": "to", "endpoint": map[string]interface{}{"tenant": "independent", "ledger": "product", "id": "product:unavailable"}, "authority": "grant:observer", "purpose": "organisation-navigation", "limit": 10}
	if status, value := request("POST", "context-records", query, actorToken); status != 200 || len(value["nodes"].([]interface{})) != 1 {
		t.Fatalf("authorized qualified discovery: %d %v", status, value)
	}
	// A replacement ContextService has no retained projection or process
	// memory; it must reconstruct the same result from Ledger operations.
	restartedContext := &history.ContextService{Tenant: "tenant", Ledger: "organisation", Store: org, Authorize: contextService.Authorize}
	restartedServer := httptest.NewServer(api.Server{Verifier: orgVerifier, Ledgers: map[string]api.Ledger{"organisation": {Service: svc, Store: org, Tenant: "tenant"}}, ContextHistory: restartedContext})
	restartBody, _ := json.Marshal(query)
	restartReq, err := http.NewRequest("POST", restartedServer.URL+"/v1/ledgers/organisation/context-records", bytes.NewReader(restartBody))
	if err != nil {
		t.Fatal(err)
	}
	restartReq.Header.Set("Authorization", "Bearer "+actorToken)
	restartResponse, err := http.DefaultClient.Do(restartReq)
	if err != nil {
		t.Fatal(err)
	}
	var restarted map[string]interface{}
	_ = json.NewDecoder(restartResponse.Body).Decode(&restarted)
	restartResponse.Body.Close()
	restartedServer.Close()
	if restartResponse.StatusCode != 200 || restarted["position"] != float64(1) || len(restarted["nodes"].([]interface{})) != 1 {
		t.Fatalf("restart discovery: %d %v", restartResponse.StatusCode, restarted)
	}
	query["authority"] = "grant:executor"
	if status, _ := request("POST", "context-records", query, actorToken); status != http.StatusForbidden {
		t.Fatalf("unauthorized catalog read: %d", status)
	}
	query["authority"] = "grant:observer"
	apply([]domain.Intent{{Kind: domain.IntentRetireNode, Payload: map[string]interface{}{"node_id": "relation:a"}}}, "approval:retire")
	recovery.PlanID = pendingID
	recovery.PlanHash = pendingHash
	if status, value := request("POST", "plan-outcome", recovery, readerToken); status != 200 || value["state"] != "stale-non-effect" {
		t.Fatalf("independent fenced non-effect: %d %v", status, value)
	}
	if status, _ := request("POST", "apply", map[string]string{"plan_id": pendingID, "plan_hash": pendingHash, "approval_id": "approval:pending"}, actorToken); status == 200 {
		t.Fatal("delayed Organisation Plan contradicted terminal non-effect")
	}
	if status, _ := request("GET", "node?id=relation%3Aa", nil, actorToken); status == 200 {
		t.Fatal("retired relationship visible as current")
	}
	if status, _ := request("GET", "node?id=relation%3Aa&position=1", nil, actorToken); status != 200 {
		t.Fatal("retirement erased historical relationship")
	}
	query["position"] = 1
	if status, _ := request("POST", "context-records", query, actorToken); status != http.StatusConflict {
		t.Fatalf("changed position was not rejected: %d", status)
	}
	var previewProductIntents []domain.Intent
	if preview := os.Getenv("GA_ORGANISATION_PREVIEW_DIR"); preview != "" {
		readPreview := func(name string) []domain.Intent {
			t.Helper()
			raw, e := os.ReadFile(filepath.Join(preview, name))
			if e != nil {
				t.Fatal(e)
			}
			raw = bytes.ReplaceAll(raw, []byte(`"garden.named.candidate"`), []byte(`"tenant"`))
			var input struct {
				Intents []domain.Intent `json:"intents"`
			}
			if e = json.Unmarshal(raw, &input); e != nil {
				t.Fatal(e)
			}
			return input.Intents
		}
		orgIntents := readPreview("organisation-intents.json")
		previewProductIntents = readPreview("product-intents.json")
		if len(orgIntents) != 13 || len(previewProductIntents) != 8 {
			t.Fatal("unexpected preview scope")
		}
		apply(orgIntents, "approval:preview-organisation")
	}
	// A second independently bound Ledger records its own assertion. This does
	// not make either Ledger's assertion an approval by the other authority.
	if err := ledgeridentity.BindNew(ownerCtx, product, ledgeridentity.Identity{Tenant: "tenant", Ledger: "product", Validator: productledger.ValidatorID}, now); err != nil {
		t.Fatal(err)
	}
	for _, g := range []struct{ id, subject, permission string }{{"grant:product-manager", owner.Participant, "manage"}, {"grant:product-approver", owner.Participant, "approve"}, {"grant:product-executor", actor.Participant, "execute"}, {"grant:product-observer", actor.Participant, "observe"}} {
		if _, err := governance.CreateGrant(ownerCtx, people, "tenant", governance.Grant{ID: g.id, Subject: g.subject, Permission: g.permission, TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}, clock); err != nil {
			t.Fatal(err)
		}
	}
	// A Product-targeted continuing manager cannot bootstrap a different
	// Ledger, and the founding owner's short-lived genesis grant cannot be
	// reused after its expiry. This exercises policy, not a live Garden.
	if _, err := governance.CreateGrant(ownerCtx, people, "tenant", governance.Grant{ID: "grant:product-long-manager", Subject: owner.Participant, Permission: "manage", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(4 * time.Hour)}, clock); err != nil {
		t.Fatal(err)
	}
	future := now.Add(2 * time.Hour)
	futureClock := func() time.Time { return future }
	laterOwner := owner
	laterOwner.IssuedAt = future.Add(-time.Minute).Unix()
	laterOwner.ExpiresAt = future.Add(10 * time.Minute).Unix()
	laterToken, err := auth.SignEd25519(laterOwner, priv)
	if err != nil {
		t.Fatal(err)
	}
	laterVerifier := verifier
	laterVerifier.Now = futureClock
	laterCtx, err := laterVerifier.Authenticate(context.Background(), laterToken, "people.grant")
	if err != nil {
		t.Fatal(err)
	}
	organisationManager := governance.Grant{ID: "grant:organisation-manager", Subject: owner.Participant, Permission: "manage", TargetLedger: "organisation", EffectiveFrom: future.Add(-time.Minute), EffectiveUntil: future.Add(time.Hour)}
	if _, err := governance.ManageGrant(laterCtx, people, "tenant", "grant:product-long-manager", "create", organisationManager, futureClock); err == nil {
		t.Fatal("Product manager unexpectedly conferred Organisation authority")
	}
	if _, err := governance.CreateGrant(laterCtx, people, "tenant", organisationManager, futureClock); err == nil {
		t.Fatal("expired genesis unexpectedly conferred Organisation authority")
	}
	productActor := actor
	productActor.CredentialID = "credential:product-author"
	productActor.Scopes = []string{"ledger.plan", "ledger.apply", "ledger.read:product"}
	productCredential := governance.Credential{ID: productActor.CredentialID, Subject: productActor.Subject, Participant: productActor.Participant, Issuer: productActor.Issuer, Audience: productActor.Audience, AllowedScopes: productActor.Scopes, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	if _, err := governance.ManageCredential(ownerCtx, people, "tenant", "grant:product-manager", "product", "issue", productCredential, clock); err != nil {
		t.Fatal(err)
	}
	productToken, err := auth.SignEd25519(productActor, priv)
	if err != nil {
		t.Fatal(err)
	}
	productSources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: "product", Now: clock}
	productGate := gardengate.PrincipalGate{Tenant: "tenant", Gate: gardengate.Gate{Approvals: productSources, Authority: productSources, Now: clock}, CheckCredential: func(ctx context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(ctx, people, p, "product", at)
	}}
	productService := kernel.NewServiceWithValidators(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), productGate.Authorize, map[string]kernel.ValidateEffect{productledger.ValidatorID: productledger.ValidateEffect, productledger.ContributionValidatorID: productledger.ContributionValidator("tenant")})
	productVerifier := verifier
	productVerifier.CheckCredential = func(ctx context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(ctx, people, p, "product", at)
	}
	productContext := &history.ContextService{Tenant: "tenant", Ledger: "product", Store: product, Authorize: func(ctx context.Context, p auth.Principal, authority, purpose, root, selector string) (bool, error) {
		if authority != "grant:product-observer" || purpose != "organisation-navigation" || (root != "catalog:product-contribution" && root != "catalog:product") {
			return false, nil
		}
		return governance.CheckGrant(ctx, people, authority, p.Participant, "observe", "product", clock())
	}}
	productServer := httptest.NewServer(api.Server{Verifier: productVerifier, Ledgers: map[string]api.Ledger{"product": {Service: productService, Store: product, Tenant: "tenant"}}, ContextHistory: productContext})
	defer productServer.Close()
	productPost := func(path string, body interface{}) (int, map[string]interface{}) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req, err := http.NewRequest("POST", productServer.URL+"/v1/ledgers/product/"+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+productToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var value map[string]interface{}
		_ = json.NewDecoder(resp.Body).Decode(&value)
		return resp.StatusCode, value
	}
	productMeta := func(kind string, data map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"ledger_id": "product", "resource_type": kind, "schema_version": "1.0.0", "data": data}
	}
	applyProduct := func(intents []domain.Intent, approval string) string {
		t.Helper()
		status, planned := productPost("plan", map[string]interface{}{"intents": intents})
		if status != 200 {
			t.Fatalf("Product plan: %d %v", status, planned)
		}
		id, _ := planned["id"].(string)
		hash, _ := planned["hash"].(string)
		if _, err := governance.Approve(ownerCtx, people, decisions, "tenant", "grant:product-approver", "product", approval, id, hash, productActor.Participant, "grant:product-executor", now.Add(time.Minute), clock); err != nil {
			t.Fatal(err)
		}
		if status, value := productPost("apply", map[string]string{"plan_id": id, "plan_hash": hash, "approval_id": approval}); status != 200 {
			t.Fatalf("Product apply: %d %v", status, value)
		}
		return id
	}
	applyProduct([]domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "product:a", "title": "Product", "meta": productMeta("product", map[string]interface{}{"description": "Synthetic Product", "purpose": "Test independent assertions"})}}}, "approval:product-base")
	oldStatus, oldPlan := productPost("plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "product:a", "title": "Delayed old writer", "meta": productMeta("product", map[string]interface{}{"description": "Delayed", "purpose": "Must not be applied"})}}}})
	if oldStatus != 200 {
		t.Fatalf("old writer Plan: %d %v", oldStatus, oldPlan)
	}
	oldID, _ := oldPlan["id"].(string)
	oldHash, _ := oldPlan["hash"].(string)
	if _, err := governance.Approve(ownerCtx, people, decisions, "tenant", "grant:product-approver", "product", "approval:old-writer", oldID, oldHash, productActor.Participant, "grant:product-executor", now.Add(time.Minute), clock); err != nil {
		t.Fatal(err)
	}
	applyProduct([]domain.Intent{{Kind: domain.IntentActivateValidator, Payload: map[string]interface{}{"from": productledger.ValidatorID, "to": productledger.ContributionValidatorID}}}, "approval:validator-transition")
	if err := ledgeridentity.RequireActiveValidator(context.Background(), product, productledger.ValidatorID); err == nil {
		t.Fatal("old validator still accepted after transition")
	}
	oldService := kernel.NewServiceWithValidators(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), productGate.Authorize, map[string]kernel.ValidateEffect{productledger.ValidatorID: productledger.ValidateEffect})
	productCtx, err := productVerifier.Authenticate(context.Background(), productToken, "ledger.apply")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oldService.Apply(productCtx, kernel.ApplyRequest{ActorID: productActor.Participant, PlanID: oldID, PlanHash: oldHash, ResolutionID: "approval:old-writer"}); err == nil {
		t.Fatal("delayed old writer applied after validator transition")
	}
	productPlan := applyProduct([]domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "contribution:a", "title": "Product contribution", "meta": productMeta("product-contribution", map[string]interface{}{"type": "contributes-to", "from": map[string]interface{}{"tenant": "tenant", "ledger": "product", "id": "product:a"}, "to": map[string]interface{}{"tenant": "tenant", "ledger": "organisation", "id": "goal:a"}})}}}, "approval:product")
	if len(previewProductIntents) > 0 {
		var roots []domain.Intent
		for _, id := range []string{"product:garden-architecture", "product:garden-browser"} {
			roots = append(roots, domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": "Synthetic Product fixture", "meta": productMeta("product", map[string]interface{}{"description": "Synthetic Product root for a proposed assertion test", "purpose": "Verify scoped contributions"})}})
		}
		applyProduct(roots, "approval:preview-products")
		applyProduct(previewProductIntents, "approval:preview-contributions")
	}
	if os.Getenv("GA_ORGANISATION_EXCHANGE") == "1" {
		script := `import { DomainLedgerRegistry } from './dist/core/ledgers/registry.js';
import { HttpPostgresLedgerAdapter } from './dist/core/ledgers/http-postgres-adapter.js';
import { productLedgerManifest } from './dist/domains/product/manifest.js';
import { exportProductTree } from './dist/domains/product/export-tree.js';
import { compileSnapshot } from './dist/domains/product/import-plan.js';
const registry=new DomainLedgerRegistry(); registry.install(new HttpPostgresLedgerAdapter(productLedgerManifest,process.env.GA_TEST_ORIGIN,async()=>process.env.GA_TEST_TOKEN));
const context={actorId:'person:author',tenantId:'tenant',namespaceId:'product',correlationId:'test',capabilities:[]};
const result=await exportProductTree(registry,context,'product:a',undefined,{authority:'grant:product-observer',purpose:'organisation-navigation'});
const intents=compileSnapshot(result.snapshot,{productTenant:'tenant'});
const found=intents.find(x=>x.payload.node_id==='contribution:a');
if (!found || found.payload.meta.data.to.id!=='goal:a' || found.payload.meta.data.to.ledger!=='organisation') throw new Error('contribution round-trip failed');
process.stdout.write(JSON.stringify(intents));`
		cmd := exec.Command("node", "--input-type=module", "-e", script)
		cmd.Dir = "../../components/registry"
		cmd.Env = append(os.Environ(), "GA_TEST_ORIGIN="+productServer.URL, "GA_TEST_TOKEN="+productToken)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("authenticated export and recompile: %v %s", err, output)
		}
		var imported []domain.Intent
		if err = json.Unmarshal(output, &imported); err != nil || len(imported) != 2 {
			t.Fatalf("invalid compiled import: %v", err)
		}
		composeScript := `import { DomainLedgerRegistry } from './dist/core/ledgers/registry.js';
import { HttpPostgresLedgerAdapter } from './dist/core/ledgers/http-postgres-adapter.js';
import { productLedgerManifest } from './dist/domains/product/manifest.js';
import { acquireOrganisationPerspective } from './dist/core/runtime-store/organisation-context.js';
const r=new DomainLedgerRegistry(); r.install(new HttpPostgresLedgerAdapter(productLedgerManifest,process.env.GA_TEST_ORIGIN,async()=>process.env.GA_TEST_TOKEN));
r.install(new HttpPostgresLedgerAdapter({...productLedgerManifest,ledgerId:'organisation'},process.env.GA_ORG_ORIGIN,async()=>process.env.GA_ORG_TOKEN));
const c={actorId:'person:author',tenantId:'tenant',namespaceId:'work',correlationId:'test',capabilities:[]};
const out=await acquireOrganisationPerspective(r,c,{product:'grant:product-observer',organisation:'grant:observer'});
if(out.sources.product.state!=='fresh'||out.sources.organisation.state!=='fresh'||out.products[0]?.reference.id!=='product:a'||out.goals[0]?.reference.id!=='goal:a'||!out.assertions.some(x=>x.reference.id==='contribution:a'&&x.to.id==='goal:a')) throw new Error('cross-Ledger context mismatch');`
		compose := exec.Command("node", "--input-type=module", "-e", composeScript)
		compose.Dir = "../../components/registry"
		compose.Env = append(os.Environ(), "GA_TEST_ORIGIN="+productServer.URL, "GA_TEST_TOKEN="+productToken, "GA_ORG_ORIGIN="+server.URL, "GA_ORG_TOKEN="+actorToken)
		if out, err := compose.CombinedOutput(); err != nil {
			t.Fatalf("authenticated Runtime composition: %v %s", err, out)
		}
		runtime := exec.Command("node", "./dist/domains/product/explorer-runtime-cli.js")
		runtime.Dir = "../../components/registry"
		runtime.Env = append(os.Environ(), "GARDEN_EXPLORER_ACCESS_MODE=ledger-wide-legacy", "GARDEN_TENANT=tenant", "GARDEN_PRODUCT_API="+productServer.URL, "GARDEN_ORGANISATION_API="+server.URL, "GARDEN_EXPLORER_STATE_DIR="+identityClientTempDir(t), "GARDEN_PARTICIPANT_TOKEN="+productToken, "GARDEN_PARTICIPANT_PROOF_COMMAND=", "GARDEN_PARTICIPANT_KEY=", "GARDEN_PARTICIPANT_BINDING=", "GARDEN_ORGANISATION_TOKEN="+actorToken, "GARDEN_ORGANISATION_PROOF_COMMAND=", "GARDEN_ORGANISATION_KEY=", "GARDEN_ORGANISATION_BINDING=", "GARDEN_PRODUCT_OBSERVE_GRANT=grant:product-observer", "GARDEN_ORGANISATION_OBSERVE_GRANT=grant:observer")
		runtime.Stdin = bytes.NewBufferString(`{"action":"organisation","reference":{"tenant":"tenant","ledger":"product","id":"organisation-perspective"},"purpose":"organisation-navigation"}`)
		runtimeOutput, err := runtime.CombinedOutput()
		if err != nil {
			t.Fatalf("Explorer Runtime request: %v %s", err, runtimeOutput)
		}
		var runtimeView struct {
			State string `json:"state"`
			Value struct {
				Products   []interface{} `json:"products"`
				Goals      []interface{} `json:"goals"`
				Assertions []interface{} `json:"assertions"`
			} `json:"value"`
		}
		if err := json.Unmarshal(runtimeOutput, &runtimeView); err != nil || runtimeView.State != "fresh" || len(runtimeView.Value.Products) < 1 || len(runtimeView.Value.Goals) < 1 || len(runtimeView.Value.Assertions) < 1 {
			t.Fatalf("Explorer Runtime view: %s %v", runtimeOutput, err)
		}
		detail := exec.Command("node", "./dist/domains/product/explorer-runtime-cli.js")
		detail.Dir = runtime.Dir
		detail.Env = runtime.Env
		detail.Stdin = bytes.NewBufferString(`{"action":"record","reference":{"tenant":"tenant","ledger":"organisation","id":"goal:a"},"purpose":"organisation-navigation"}`)
		detailOutput, err := detail.CombinedOutput()
		if err != nil {
			t.Fatalf("Explorer Goal detail: %v %s", err, detailOutput)
		}
		var detailView struct {
			State string `json:"state"`
			Value struct {
				Node struct {
					ID string `json:"node_id"`
				} `json:"node"`
			} `json:"value"`
		}
		if err = json.Unmarshal(detailOutput, &detailView); err != nil || detailView.State != "fresh" || detailView.Value.Node.ID != "goal:a" {
			t.Fatalf("Explorer Goal detail mismatch: %s %v", detailOutput, err)
		}
		_, replacementDSN := database(t)
		replacement := open(replacementDSN)
		if err := ledgeridentity.BindNew(ownerCtx, replacement, ledgeridentity.Identity{Tenant: "tenant", Ledger: "product", Validator: productledger.ContributionValidatorID}, now); err != nil {
			t.Fatal(err)
		}
		replacementService := kernel.NewServiceWithValidators(replacement, planner.NewPlanner(replacement, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), productGate.Authorize, map[string]kernel.ValidateEffect{productledger.ContributionValidatorID: productledger.ContributionValidator("tenant")})
		replacementContext := &history.ContextService{Tenant: "tenant", Ledger: "product", Store: replacement, Authorize: productContext.Authorize}
		replacementServer := httptest.NewServer(api.Server{Verifier: productVerifier, Ledgers: map[string]api.Ledger{"product": {Service: replacementService, Store: replacement, Tenant: "tenant"}}, ContextHistory: replacementContext})
		defer replacementServer.Close()
		postReplacement := func(path string, body interface{}) (int, map[string]interface{}) {
			t.Helper()
			raw, _ := json.Marshal(body)
			req, err := http.NewRequest("POST", replacementServer.URL+"/v1/ledgers/product/"+path, bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+productToken)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var value map[string]interface{}
			_ = json.NewDecoder(resp.Body).Decode(&value)
			return resp.StatusCode, value
		}
		status, prepared := postReplacement("plan", map[string]interface{}{"intents": imported})
		if status != 200 {
			t.Fatalf("replacement import Plan: %d %v", status, prepared)
		}
		importID, _ := prepared["id"].(string)
		importHash, _ := prepared["hash"].(string)
		if _, err := governance.Approve(ownerCtx, people, decisions, "tenant", "grant:product-approver", "product", "approval:portable-import", importID, importHash, productActor.Participant, "grant:product-executor", now.Add(time.Minute), clock); err != nil {
			t.Fatal(err)
		}
		if status, value := postReplacement("apply", map[string]string{"plan_id": importID, "plan_hash": importHash, "approval_id": "approval:portable-import"}); status != 200 {
			t.Fatalf("replacement import: %d %v", status, value)
		}
		cmd = exec.Command("node", "--input-type=module", "-e", script)
		cmd.Dir = "../../components/registry"
		cmd.Env = append(os.Environ(), "GA_TEST_ORIGIN="+replacementServer.URL, "GA_TEST_TOKEN="+productToken)
		reexport, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("authenticated re-export: %v %s", err, reexport)
		}
		var roundtrip []domain.Intent
		if err = json.Unmarshal(reexport, &roundtrip); err != nil || len(roundtrip) != 2 {
			t.Fatalf("invalid re-export: %v", err)
		}
	}
	productGet := func(path string) (int, map[string]interface{}) {
		t.Helper()
		req, err := http.NewRequest("GET", productServer.URL+"/v1/ledgers/product/"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+productToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var value map[string]interface{}
		_ = json.NewDecoder(resp.Body).Decode(&value)
		return resp.StatusCode, value
	}
	if status, value := productGet("operation?plan_id=" + url.QueryEscape(productPlan)); status != 200 || value["plan_id"] != productPlan {
		t.Fatalf("Product receipt: %d %v", status, value)
	}
	status, retiredPlan := productPost("plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentRetireNode, Payload: map[string]interface{}{"node_id": "contribution:a"}}}})
	if status != 200 {
		t.Fatalf("Product retirement Plan: %d %v", status, retiredPlan)
	}
	retiredID, _ := retiredPlan["id"].(string)
	retiredHash, _ := retiredPlan["hash"].(string)
	if _, err := governance.Approve(ownerCtx, people, decisions, "tenant", "grant:product-approver", "product", "approval:product-retire", retiredID, retiredHash, productActor.Participant, "grant:product-executor", now.Add(time.Minute), clock); err != nil {
		t.Fatal(err)
	}
	if status, value := productPost("apply", map[string]string{"plan_id": retiredID, "plan_hash": retiredHash, "approval_id": "approval:product-retire"}); status != 200 {
		t.Fatalf("Product retirement: %d %v", status, value)
	}
	if status, _ := productGet("node?id=contribution%3Aa"); status == 200 {
		t.Fatal("retired Product contribution visible as current")
	}
	if status, _ := productGet("node?id=contribution%3Aa&position=3"); status != 200 {
		t.Fatal("retired Product contribution unavailable historically")
	}
	if _, err := governance.ManageCredential(ownerCtx, people, "tenant", "grant:manager", "organisation", "revoke", credential, clock); err != nil {
		t.Fatal(err)
	}
	if status, _ := request("GET", "node?id=goal%3Aa", nil, actorToken); status != http.StatusForbidden {
		t.Fatalf("revoked credential read: %d", status)
	}
	if os.Getenv("GA_ORGANISATION_RESTORE") == "1" {
		verifyOrganisationRestore(t, pd, dd, od, td)
	}
}
