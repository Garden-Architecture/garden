package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/materialblob"
	"garden.local/architecture/internal/organisationledger"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
)

func TestProductObservationHTTPRequiresScopedPeopleAuthority(t *testing.T) {
	_, pd := database(t)
	_, td := database(t)
	_, od := database(t)
	_, dd := database(t)
	people, e := store.NewPostgresStore(pd)
	if e != nil {
		t.Fatal(e)
	}
	defer people.Close()
	product, e := store.NewPostgresStore(td)
	if e != nil {
		t.Fatal(e)
	}
	defer product.Close()
	organisation, e := store.NewPostgresStore(od)
	if e != nil {
		t.Fatal(e)
	}
	defer organisation.Close()
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	tenant := "tenant.observation"
	owner, ownerCtx := seedIdentityOwner(t, people, tenant, "product", now)
	identity := ledgeridentity.Identity{Tenant: tenant, Ledger: "product", Validator: productledger.ValidatorID}
	if e = ledgeridentity.BindNew(ownerCtx, product, identity, now); e != nil {
		t.Fatal(e)
	}
	seedIdentityParticipant(t, people, ownerCtx, owner.Participant, tenant, "software:reader")
	manager := seedManagerGrant(t, people, ownerCtx, owner.Participant, tenant, "product", now)
	grant := governance.Grant{ID: "grant:gate-view", Subject: "software:reader", Permission: "observe-product", TargetLedger: "product", TargetResource: "product:gate", Purpose: "review-gate", PolicyVersion: governance.ProductObservationPolicyVersion, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "create", grant, clock); e != nil {
		t.Fatal(e)
	}
	connection := governance.Connection{ID: "connection:reader", Participant: grant.Subject, TargetLedger: "product", Purpose: grant.Purpose, Actions: []string{"read"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, e = governance.ManageConnection(ownerCtx, people, tenant, manager, "issue", connection, clock); e != nil {
		t.Fatal(e)
	}
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p := auth.Principal{CredentialID: "credential:reader", Subject: "reader", Participant: grant.Subject, Tenant: tenant, Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.observe-product:product"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	credential := governance.Credential{ID: p.CredentialID, Subject: p.Subject, Participant: p.Participant, Issuer: p.Issuer, Audience: p.Audience, AllowedScopes: p.Scopes, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	if _, e = governance.ManageCredential(ownerCtx, people, tenant, manager, "product", "issue", credential, clock); e != nil {
		t.Fatal(e)
	}
	token, e := auth.SignEd25519(p, priv)
	if e != nil {
		t.Fatal(e)
	}
	verifier := auth.Verifier{PublicKey: pub, Issuer: p.Issuer, Audience: p.Audience, Now: clock}
	svc := kernel.NewServiceWithValidators(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(_ context.Context, req kernel.ApplyRequest, _ domain.Plan) error {
		req.Authorization.Kind = "approval"
		return nil
	}, map[string]kernel.ValidateEffect{productledger.ValidatorID: productledger.ValidateEffect, productledger.ContributionValidatorID: productledger.ContributionValidator(tenant)})
	node := func(id, kind string, data map[string]interface{}) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": id, "meta": map[string]interface{}{"ledger_id": "product", "resource_type": kind, "schema_version": "1.0.0", "data": data}}}
	}
	link := func(id, from, to string) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": id, "from_node_id": from, "to_node_id": to, "type": "contains"}}
	}
	plan, e := svc.Plan(context.Background(), kernel.PlanRequest{ActorID: "fixture", Intents: []domain.Intent{node("product:gate", "product", map[string]interface{}{"description": "Gate", "purpose": "Trust", "snapshotMetadata": map[string]interface{}{"private": "do not disclose"}}), node("product:other", "product", map[string]interface{}{"description": "Other", "purpose": "Other"}), node("goal:gate", "goal", map[string]interface{}{"outcome": "Trust"}), node("job:gate", "job", map[string]interface{}{"jobToBeDone": "Evaluate governed actions"}), link("link:gate", "product:gate", "goal:gate"), link("link:gate-job", "goal:gate", "job:gate")}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = svc.Apply(context.Background(), kernel.ApplyRequest{ActorID: "fixture", PlanID: plan.ID, PlanHash: plan.Hash}); e != nil {
		t.Fatal(e)
	}
	materialPlan, e := svc.Plan(context.Background(), kernel.PlanRequest{ActorID: "fixture", Intents: []domain.Intent{{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "material:gate", "node_id": "job:gate", "content_ref": "https://example.invalid/private-evidence", "media_type": "text/plain", "meta": map[string]interface{}{"title": "Synthetic evidence", "private": "sensitive metadata"}}}}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = svc.Apply(context.Background(), kernel.ApplyRequest{ActorID: "fixture", PlanID: materialPlan.ID, PlanHash: materialPlan.Hash}); e != nil {
		t.Fatal(e)
	}
	materialRoot := identityClientTempDir(t)
	digest, materialSize, e := materialblob.Stage(materialRoot, strings.NewReader("synthetic authorised bytes"))
	if e != nil {
		t.Fatal(e)
	}
	contentPlan, e := svc.Plan(context.Background(), kernel.PlanRequest{ActorID: "fixture", Intents: []domain.Intent{{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "material:local", "node_id": "job:gate", "content_ref": "garden-material://sha256/" + digest, "hash": "sha256:" + digest, "byte_size": float64(materialSize), "media_type": "text/plain", "meta": map[string]interface{}{"title": "Local evidence"}}}}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = svc.Apply(context.Background(), kernel.ApplyRequest{ActorID: "fixture", PlanID: contentPlan.ID, PlanHash: contentPlan.Hash}); e != nil {
		t.Fatal(e)
	}
	activate, e := svc.Plan(context.Background(), kernel.PlanRequest{ActorID: "fixture", Intents: []domain.Intent{{Kind: domain.IntentActivateValidator, Payload: map[string]interface{}{"from": productledger.ValidatorID, "to": productledger.ContributionValidatorID}}}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = svc.Apply(context.Background(), kernel.ApplyRequest{ActorID: "fixture", PlanID: activate.ID, PlanHash: activate.Hash}); e != nil {
		t.Fatal(e)
	}
	contributionPlan, e := svc.Plan(context.Background(), kernel.PlanRequest{ActorID: "fixture", Intents: []domain.Intent{node("contribution:gate", "product-contribution", map[string]interface{}{"type": "contributes-to", "from": map[string]interface{}{"tenant": tenant, "ledger": "product", "id": "product:gate"}, "to": map[string]interface{}{"tenant": tenant, "ledger": "organisation", "id": "goal:trust"}, "effectiveFrom": now.Add(-time.Minute).Format(time.RFC3339Nano), "effectiveUntil": now.Add(time.Hour).Format(time.RFC3339Nano), "provenance": map[string]interface{}{"private": "must not disclose"}})}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = svc.Apply(context.Background(), kernel.ApplyRequest{ActorID: "fixture", PlanID: contributionPlan.ID, PlanHash: contributionPlan.Hash}); e != nil {
		t.Fatal(e)
	}
	if e = ledgeridentity.BindNew(ownerCtx, organisation, ledgeridentity.Identity{Tenant: tenant, Ledger: "organisation", Validator: organisationledger.ValidatorID}, now); e != nil {
		t.Fatal(e)
	}
	orgManager := governance.Grant{ID: "grant:org-manager", Subject: owner.Participant, Permission: "manage", TargetLedger: "organisation", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(30 * time.Minute)}
	if _, e = governance.CreateGrant(ownerCtx, people, tenant, orgManager, clock); e != nil {
		t.Fatal(e)
	}
	orgGrant := governance.Grant{ID: "grant:org-goal", Subject: grant.Subject, Permission: "observe-entity", TargetLedger: "organisation", TargetResource: "goal:trust", Purpose: grant.Purpose, PolicyVersion: governance.OrganisationEntityObservationPolicyVersion, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, orgManager.ID, "create", orgGrant, clock); e != nil {
		t.Fatal(e)
	}
	orgConnection := governance.Connection{ID: "connection:org-reader", Participant: grant.Subject, TargetLedger: "organisation", Purpose: grant.Purpose, Actions: []string{"read"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, e = governance.ManageConnection(ownerCtx, people, tenant, orgManager.ID, "issue", orgConnection, clock); e != nil {
		t.Fatal(e)
	}
	orgPrincipal := p
	orgPrincipal.CredentialID, orgPrincipal.Scopes = "credential:org-reader", []string{"ledger.observe-entity:organisation"}
	orgCredential := governance.Credential{ID: orgPrincipal.CredentialID, Subject: p.Subject, Participant: p.Participant, Issuer: p.Issuer, Audience: p.Audience, AllowedScopes: orgPrincipal.Scopes, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	if _, e = governance.ManageCredential(ownerCtx, people, tenant, orgManager.ID, "organisation", "issue", orgCredential, clock); e != nil {
		t.Fatal(e)
	}
	orgToken, e := auth.SignEd25519(orgPrincipal, priv)
	if e != nil {
		t.Fatal(e)
	}
	orgService := kernel.NewServiceWithValidators(organisation, planner.NewPlanner(organisation, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil }, map[string]kernel.ValidateEffect{organisationledger.ValidatorID: organisationledger.Validator(tenant)})
	orgIntent := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "goal:trust", "title": "Trust", "meta": map[string]interface{}{"ledger_id": "organisation", "resource_type": "organisation-goal", "schema_version": "1.0.0", "data": map[string]interface{}{"outcome": "Independent trust outcome"}}}}
	orgPlan, e := orgService.Plan(context.Background(), kernel.PlanRequest{ActorID: "fixture", Intents: []domain.Intent{orgIntent}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = orgService.Apply(context.Background(), kernel.ApplyRequest{ActorID: "fixture", PlanID: orgPlan.ID, PlanHash: orgPlan.Hash}); e != nil {
		t.Fatal(e)
	}
	h := api.ProductObservation{Verifier: verifier, People: people, Product: product, Tenant: tenant, Now: clock, CheckCredential: func(c context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(c, people, p, "product", at)
	}, CheckConnection: func(c context.Context, p auth.Principal, id, purpose string, at time.Time) error {
		_, err := governance.CheckConnection(c, people, p, id, "product", purpose, "read", at)
		return err
	}, CheckProductAuthority: func(c context.Context, s *store.PostgresStore, tenant string) error {
		return ledgeridentity.Require(c, s, ledgeridentity.Identity{Tenant: tenant, Ledger: "product", Validator: productledger.ValidatorID})
	}}
	srv := httptest.NewServer(h)
	defer srv.Close()
	get := func(root, id, purpose, bearer string) (int, string) {
		t.Helper()
		values := url.Values{"product": {root}, "node": {id}, "authority": {grant.ID}, "purpose": {purpose}}
		req, e := http.NewRequest(http.MethodGet, srv.URL+"/v1/product-observation?"+values.Encode(), nil)
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Garden-Connection", connection.ID)
		resp, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		b, e := io.ReadAll(resp.Body)
		if e != nil {
			t.Fatal(e)
		}
		return resp.StatusCode, string(b)
	}
	code, body := get(grant.TargetResource, grant.TargetResource, grant.Purpose, token)
	if code != http.StatusOK || strings.Contains(body, "do not disclose") || strings.Contains(body, "product:other") {
		t.Fatalf("scope or filtering failed: %d %s", code, body)
	}
	var view struct {
		Position int64 `json:"position"`
		Children []struct {
			ID string `json:"id"`
		} `json:"children"`
	}
	if json.Unmarshal([]byte(body), &view) != nil || view.Position < 1 || len(view.Children) != 1 || view.Children[0].ID != "goal:gate" {
		t.Fatalf("navigation: %s", body)
	}
	// A narrower version is independently governed. A root-only grant must not
	// reveal child existence or permit a direct child lookup.
	entityGrant := grant
	entityGrant.ID = "grant:goal-only"
	entityGrant.PolicyVersion = governance.ProductSubtreeObservationPolicyVersion
	entityGrant.AllowedResources = []string{"goal:gate"}
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "create", entityGrant, clock); e != nil {
		t.Fatal(e)
	}
	originalID := grant.ID
	grant.ID = entityGrant.ID
	code, body = get("product:gate", "goal:gate", grant.Purpose, token)
	if code != http.StatusOK || strings.Contains(body, "job:gate") {
		t.Fatalf("entity-only leaked child: %d %s", code, body)
	}
	if code, _ = get("product:gate", "job:gate", grant.Purpose, token); code != http.StatusForbidden {
		t.Fatalf("entity-only child lookup: %d", code)
	}
	if code, _ = get("product:gate", "product:gate", grant.Purpose, token); code != http.StatusForbidden {
		t.Fatalf("subtree parent disclosed: %d", code)
	}
	subtreeGrant := entityGrant
	subtreeGrant.ID = "grant:goal-subtree"
	subtreeGrant.AllowedIncrements = []string{"contains"}
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "create", subtreeGrant, clock); e != nil {
		t.Fatal(e)
	}
	grant.ID = subtreeGrant.ID
	code, body = get("product:gate", "goal:gate", grant.Purpose, token)
	if code != http.StatusOK || !strings.Contains(body, "job:gate") {
		t.Fatalf("explicit subtree traversal: %d %s", code, body)
	}
	if code, _ = get("product:gate", "job:gate", grant.Purpose, token); code != http.StatusOK {
		t.Fatalf("authorised child lookup: %d", code)
	}
	if code, _ = get("product:gate", "product:gate", grant.Purpose, token); code != http.StatusForbidden {
		t.Fatalf("subtree parent disclosed: %d", code)
	}
	grant.ID = originalID
	// Run the actual opt-in Ledger composition as a separate process; the
	// independent Runtime below must call that process, not the test handler.
	executable := filepath.Join(identityClientTempDir(t), "garden-ledger")
	build := exec.Command("go", "build", "-o", executable, "./cmd/garden-ledger")
	build.Dir = "../.."
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build Ledger: %v %s", err, output)
	}
	child := exec.Command(executable)
	child.Env = append(os.Environ(), "GARDEN_TARGET_DSN="+td, "GARDEN_PEOPLE_DSN="+pd, "GARDEN_DECISION_DSN="+dd, "GARDEN_TENANT="+tenant, "GARDEN_LEDGER_ID=product", "GARDEN_ISSUER="+p.Issuer, "GARDEN_AUDIENCE="+p.Audience, "GARDEN_AUTH_ED25519_PUBLIC_BASE64="+base64.StdEncoding.EncodeToString(pub), "GARDEN_CONNECTION_REQUIRED=1", "GARDEN_PRODUCT_OBSERVATION=1", "GARDEN_MATERIAL_DIR="+materialRoot, "GARDEN_BIND=127.0.0.1:0")
	stdout, e := child.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	var stderr bytes.Buffer
	child.Stderr = &stderr
	if e = child.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	line, e := bufio.NewReader(stdout).ReadString('\n')
	if e != nil || !strings.HasPrefix(line, "listening ") {
		t.Fatalf("Ledger start: %v %s", e, stderr.String())
	}
	serviceOrigin := "http://" + strings.TrimSpace(strings.TrimPrefix(line, "listening "))
	rootGrant := grant
	rootGrant.ID, rootGrant.PolicyVersion, rootGrant.AllowedResources = "grant:product-root", governance.ProductSubtreeObservationPolicyVersion, []string{"product:gate"}
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "create", rootGrant, clock); e != nil {
		t.Fatal(e)
	}
	orgChild := exec.Command(executable)
	orgChild.Env = append(os.Environ(), "GARDEN_TARGET_DSN="+od, "GARDEN_PEOPLE_DSN="+pd, "GARDEN_DECISION_DSN="+dd, "GARDEN_TENANT="+tenant, "GARDEN_LEDGER_ID=organisation", "GARDEN_ISSUER="+p.Issuer, "GARDEN_AUDIENCE="+p.Audience, "GARDEN_AUTH_ED25519_PUBLIC_BASE64="+base64.StdEncoding.EncodeToString(pub), "GARDEN_CONNECTION_REQUIRED=1", "GARDEN_ORGANISATION_OBSERVATION=1", "GARDEN_BIND=127.0.0.1:0")
	orgStdout, e := orgChild.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	var orgStderr bytes.Buffer
	orgChild.Stderr = &orgStderr
	if e = orgChild.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = orgChild.Process.Kill(); _ = orgChild.Wait() })
	orgLine, e := bufio.NewReader(orgStdout).ReadString('\n')
	if e != nil || !strings.HasPrefix(orgLine, "listening ") {
		t.Fatalf("Organisation Ledger start: %v %s", e, orgStderr.String())
	}
	orgOrigin := "http://" + strings.TrimSpace(strings.TrimPrefix(orgLine, "listening "))
	relationGrant := governance.Grant{ID: "grant:contribution", Subject: grant.Subject, Permission: "observe-product-contribution", TargetLedger: "product", TargetResource: "contribution:gate", Purpose: grant.Purpose, PolicyVersion: governance.ProductContributionObservationPolicyVersion, AllowedResources: []string{"product:gate", "product:gate"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "create", relationGrant, clock); e != nil {
		t.Fatal(e)
	}
	relationRead := func(nodeAuthority, relationAuthority, relationship string) (int, string) {
		t.Helper()
		q := url.Values{"product": {"product:gate"}, "node": {"product:gate"}, "relationship": {relationship}, "node_authority": {nodeAuthority}, "relationship_authority": {relationAuthority}, "purpose": {grant.Purpose}}
		req, err := http.NewRequest(http.MethodGet, serviceOrigin+"/v1/product-contribution-observation?"+q.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Garden-Connection", connection.ID)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(b)
	}
	relationStatus, relationBody := relationRead(rootGrant.ID, relationGrant.ID, "contribution:gate")
	if relationStatus != http.StatusOK || !strings.Contains(relationBody, "goal:trust") || !strings.Contains(relationBody, "effectiveFrom") || !strings.Contains(relationBody, "effectiveUntil") || !strings.Contains(relationBody, governance.ProductContributionObservationPolicyVersion) || strings.Contains(relationBody, "must not disclose") {
		t.Fatalf("contribution disclosure: %d %s", relationStatus, relationBody)
	}
	relationClient, e := filepath.Abs("../../components/registry/dist/domains/product/scoped-observation-runtime.js")
	if e != nil {
		t.Fatal(e)
	}
	relationProgram := `
const {ScopedObservationRuntime}=await import(process.env.GARDEN_TEST_CLIENT);
const {LocalInterests}=await import(process.env.GARDEN_TEST_COMPOSE_INTERESTS);
const interests=new LocalInterests(process.env.GARDEN_TEST_COMPOSE_STATE,'software:reader');
const config={tenant:process.env.GARDEN_TEST_TENANT,product:'product:gate',participant:'software:reader',purpose:'review-gate',authority:'grant:product-root',expectedPolicy:'garden.product.observe.v2',connection:'connection:reader',origin:process.env.GARDEN_TEST_ORIGIN};
const runtime=new ScopedObservationRuntime(config,interests,(url,init)=>fetch(url,{...init,headers:{...init.headers,Authorization:'Bearer '+process.env.GARDEN_TEST_TOKEN}}));
const result=await runtime.acquireContribution('contribution:gate','grant:contribution','garden.product.contribution.v1');
if(result.state!=='fresh'||result.value.relationship.to.id!=='goal:trust'||result.value.relationship.to.ledger!=='organisation')process.exit(1);
if((await runtime.acquireContribution('contribution:gate','grant:contribution','wrong-policy')).state!=='unavailable')process.exit(2);
const {ScopedOrganisationObservationRuntime}=await import(process.env.GARDEN_TEST_ORG_CLIENT);
const target=result.value.relationship.to;
if(target.tenant!==config.tenant)process.exit(3);
const org=new ScopedOrganisationObservationRuntime({tenant:target.tenant,participant:config.participant,purpose:config.purpose,authority:'grant:org-goal',expectedPolicy:'garden.organisation.entity-observe.v1',connection:'connection:org-reader',origin:process.env.GARDEN_TEST_ORG_ORIGIN},interests,(url,init)=>fetch(url,{...init,headers:{...init.headers,Authorization:'Bearer '+process.env.GARDEN_TEST_ORG_TOKEN}}));
const {acquireContributionContext}=await import(process.env.GARDEN_TEST_COMPOSE_CLIENT);
const composed=await acquireContributionContext(runtime,org,'contribution:gate','grant:contribution','garden.product.contribution.v1',new Date(Date.now()+60000));
if(composed.consistency!=='independent-ledger-reads'||composed.assertion.state!=='fresh'||!composed.target)process.exit(6);
const goal=composed.target;
if(goal.state!==process.env.GARDEN_TEST_EXPECT_ORG)process.exit(4);
if(goal.state==='fresh'&&goal.value.node.attributes.outcome!=='Independent trust outcome')process.exit(5);
`
	orgClient, e := filepath.Abs("../../components/registry/dist/domains/organisation/scoped-observation-runtime.js")
	if e != nil {
		t.Fatal(e)
	}
	composeClient, e := filepath.Abs("../../components/registry/dist/domains/product/scoped-contribution-context.js")
	if e != nil {
		t.Fatal(e)
	}
	composeInterests, e := filepath.Abs("../../components/registry/dist/core/runtime-store/interests.js")
	if e != nil {
		t.Fatal(e)
	}
	composeState := identityClientTempDir(t)
	compose := func(expected string) {
		t.Helper()
		command := exec.Command("node", "--input-type=module", "-e", relationProgram)
		command.Env = append(os.Environ(), "GARDEN_TEST_CLIENT="+relationClient, "GARDEN_TEST_TENANT="+tenant, "GARDEN_TEST_ORIGIN="+serviceOrigin, "GARDEN_TEST_TOKEN="+token, "GARDEN_TEST_ORG_CLIENT="+orgClient, "GARDEN_TEST_COMPOSE_CLIENT="+composeClient, "GARDEN_TEST_COMPOSE_INTERESTS="+composeInterests, "GARDEN_TEST_COMPOSE_STATE="+composeState, "GARDEN_TEST_ORG_ORIGIN="+orgOrigin, "GARDEN_TEST_ORG_TOKEN="+orgToken, "GARDEN_TEST_EXPECT_ORG="+expected)
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("scoped cross-Ledger context: %v %s", err, out)
		}
	}
	compose("fresh")
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, orgManager.ID, "revoke", governance.Grant{ID: orgGrant.ID, TargetLedger: "organisation"}, clock); e != nil {
		t.Fatal(e)
	}
	compose("restricted")
	if relationStatus, _ = relationRead(entityGrant.ID, relationGrant.ID, "contribution:gate"); relationStatus != http.StatusForbidden {
		t.Fatalf("parent not disclosed by goal grant: %d", relationStatus)
	}
	if relationStatus, _ = relationRead(rootGrant.ID, rootGrant.ID, "contribution:gate"); relationStatus != http.StatusForbidden {
		t.Fatalf("node authority enabled relationship: %d", relationStatus)
	}
	if relationStatus, _ = relationRead(rootGrant.ID, relationGrant.ID, "contribution:other"); relationStatus != http.StatusForbidden {
		t.Fatalf("wrong relationship disclosed: %d", relationStatus)
	}
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "revoke", governance.Grant{ID: relationGrant.ID, TargetLedger: "product"}, clock); e != nil {
		t.Fatal(e)
	}
	if relationStatus, _ = relationRead(rootGrant.ID, relationGrant.ID, "contribution:gate"); relationStatus != http.StatusForbidden {
		t.Fatalf("revoked relationship grant: %d", relationStatus)
	}
	invalidateProgram := `
const {ScopedObservationRuntime}=await import(process.env.GARDEN_TEST_CLIENT);
const {ScopedOrganisationObservationRuntime}=await import(process.env.GARDEN_TEST_ORG_CLIENT);
const {LocalInterests}=await import(process.env.GARDEN_TEST_COMPOSE_INTERESTS);
const {acquireContributionContext,releaseContributionContext}=await import(process.env.GARDEN_TEST_COMPOSE_CLIENT);
const interests=new LocalInterests(process.env.GARDEN_TEST_COMPOSE_STATE,'software:reader');
const config={tenant:process.env.GARDEN_TEST_TENANT,product:'product:gate',participant:'software:reader',purpose:'review-gate',authority:'grant:product-root',expectedPolicy:'garden.product.observe.v2',connection:'connection:reader',origin:process.env.GARDEN_TEST_ORIGIN};
const product=new ScopedObservationRuntime(config,interests,(url,init)=>fetch(url,{...init,headers:{...init.headers,Authorization:'Bearer '+process.env.GARDEN_TEST_TOKEN}}));
const org=new ScopedOrganisationObservationRuntime({tenant:config.tenant,participant:config.participant,purpose:config.purpose,authority:'grant:org-goal',expectedPolicy:'garden.organisation.entity-observe.v1',connection:'connection:org-reader',origin:process.env.GARDEN_TEST_ORG_ORIGIN},interests,async()=>{throw new Error('Restricted relationship must not request target')});
const previous={state:'fresh',value:JSON.parse(process.env.GARDEN_TEST_RELATION)};
const result=await acquireContributionContext(product,org,'contribution:gate','grant:contribution','garden.product.contribution.v1',new Date(Date.now()+60000),previous);
if(result.assertion.state!=='restricted'||result.target!==undefined)process.exit(1);
const active=await interests.active(new Date());
if(active.some(i=>i.ledger==='organisation')||!active.some(i=>i.root==='contribution:gate'))process.exit(2);
await releaseContributionContext(product,org,'contribution:gate','grant:contribution','garden.product.contribution.v1',previous);
if((await interests.active(new Date())).length!==0)process.exit(3);
`
	invalidateCommand := exec.Command("node", "--input-type=module", "-e", invalidateProgram)
	invalidateCommand.Env = append(os.Environ(), "GARDEN_TEST_CLIENT="+relationClient, "GARDEN_TEST_TENANT="+tenant, "GARDEN_TEST_ORIGIN="+serviceOrigin, "GARDEN_TEST_TOKEN="+token, "GARDEN_TEST_ORG_CLIENT="+orgClient, "GARDEN_TEST_COMPOSE_CLIENT="+composeClient, "GARDEN_TEST_COMPOSE_INTERESTS="+composeInterests, "GARDEN_TEST_COMPOSE_STATE="+composeState, "GARDEN_TEST_ORG_ORIGIN="+orgOrigin, "GARDEN_TEST_RELATION="+relationBody)
	if out, err := invalidateCommand.CombinedOutput(); err != nil {
		t.Fatalf("scoped relationship invalidation: %v %s", err, out)
	}
	materialGrant := governance.Grant{ID: "grant:material", Subject: grant.Subject, Permission: "observe-material-metadata", TargetLedger: "product", TargetResource: "material:gate", Purpose: grant.Purpose, PolicyVersion: governance.MaterialMetadataObservationPolicyVersion, AllowedResources: []string{"product:gate", "job:gate"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "create", materialGrant, clock); e != nil {
		t.Fatal(e)
	}
	materialRead := func(nodeAuth, materialAuth, productID, nodeID, materialID, purpose string) (int, string) {
		t.Helper()
		q := url.Values{"product": {productID}, "node": {nodeID}, "material": {materialID}, "node_authority": {nodeAuth}, "material_authority": {materialAuth}, "purpose": {purpose}}
		req, err := http.NewRequest(http.MethodGet, serviceOrigin+"/v1/product-material-observation?"+q.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Garden-Connection", connection.ID)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(b)
	}
	status, result := materialRead(subtreeGrant.ID, materialGrant.ID, "product:gate", "job:gate", "material:gate", grant.Purpose)
	if status != http.StatusOK || !strings.Contains(result, "Synthetic evidence") || !strings.Contains(result, governance.MaterialMetadataObservationPolicyVersion) || strings.Contains(result, "private-evidence") || strings.Contains(result, "sensitive metadata") {
		t.Fatalf("material metadata disclosure: %d %s", status, result)
	}
	materialClient, e := filepath.Abs("../../components/registry/dist/domains/product/scoped-observation-runtime.js")
	if e != nil {
		t.Fatal(e)
	}
	materialProgram := `
const {ScopedObservationRuntime}=await import(process.env.GARDEN_TEST_CLIENT);
const config={tenant:process.env.GARDEN_TEST_TENANT,product:'product:gate',participant:'software:reader',purpose:'review-gate',authority:'grant:goal-subtree',expectedPolicy:'garden.product.observe.v2',connection:'connection:reader',origin:process.env.GARDEN_TEST_ORIGIN};
const runtime=new ScopedObservationRuntime(config,{put:async()=>{},release:async()=>{}},(url,init)=>fetch(url,{...init,headers:{...init.headers,Authorization:'Bearer '+process.env.GARDEN_TEST_TOKEN}}));
const result=await runtime.acquireMaterial('job:gate','material:gate','grant:material','garden.product.material-metadata.v1');
if(result.state!=='fresh'||result.value.material.title!=='Synthetic evidence')process.exit(1);
const wrong=await runtime.acquireMaterial('job:gate','material:gate','grant:material','wrong-policy');
if(wrong.state!=='unavailable')process.exit(2);
`
	materialCommand := exec.Command("node", "--input-type=module", "-e", materialProgram)
	materialCommand.Env = append(os.Environ(), "GARDEN_TEST_CLIENT="+materialClient, "GARDEN_TEST_TENANT="+tenant, "GARDEN_TEST_ORIGIN="+serviceOrigin, "GARDEN_TEST_TOKEN="+token)
	if out, err := materialCommand.CombinedOutput(); err != nil {
		t.Fatalf("scoped Runtime material metadata: %v %s", err, out)
	}
	contentGrant := materialGrant
	contentGrant.ID, contentGrant.Permission, contentGrant.TargetResource, contentGrant.PolicyVersion = "grant:content", "observe-material-content", "material:local", governance.MaterialContentObservationPolicyVersion
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "create", contentGrant, clock); e != nil {
		t.Fatal(e)
	}
	contentRead := func(authority, id string) (int, string) {
		t.Helper()
		q := url.Values{"product": {"product:gate"}, "node": {"job:gate"}, "material": {id}, "node_authority": {subtreeGrant.ID}, "material_authority": {authority}, "purpose": {grant.Purpose}}
		req, err := http.NewRequest(http.MethodGet, serviceOrigin+"/v1/product-material-content-observation?"+q.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Garden-Connection", connection.ID)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(b)
	}
	contentStatus, contentBody := contentRead(contentGrant.ID, "material:local")
	var contentResult struct {
		Material struct {
			Content []byte `json:"content_base64"`
		} `json:"material"`
	}
	if contentStatus != http.StatusOK || json.Unmarshal([]byte(contentBody), &contentResult) != nil || string(contentResult.Material.Content) != "synthetic authorised bytes" || !strings.Contains(contentBody, governance.MaterialContentObservationPolicyVersion) {
		t.Fatalf("content disclosure: %d %s", contentStatus, contentBody)
	}
	contentProgram := `
const {ScopedObservationRuntime}=await import(process.env.GARDEN_TEST_CLIENT);
const config={tenant:process.env.GARDEN_TEST_TENANT,product:'product:gate',participant:'software:reader',purpose:'review-gate',authority:'grant:goal-subtree',expectedPolicy:'garden.product.observe.v2',connection:'connection:reader',origin:process.env.GARDEN_TEST_ORIGIN};
const runtime=new ScopedObservationRuntime(config,{put:async()=>{},release:async()=>{}},(url,init)=>fetch(url,{...init,headers:{...init.headers,Authorization:'Bearer '+process.env.GARDEN_TEST_TOKEN}}));
const result=await runtime.acquireMaterialContent('job:gate','material:local','grant:content','garden.product.material-content.v1');
if(result.state!=='fresh'||Buffer.from(result.value.material.content_base64,'base64').toString()!=='synthetic authorised bytes')process.exit(1);
if((await runtime.acquireMaterialContent('job:gate','material:local','grant:content','wrong-policy')).state!=='unavailable')process.exit(2);
`
	contentCommand := exec.Command("node", "--input-type=module", "-e", contentProgram)
	contentCommand.Env = append(os.Environ(), "GARDEN_TEST_CLIENT="+materialClient, "GARDEN_TEST_TENANT="+tenant, "GARDEN_TEST_ORIGIN="+serviceOrigin, "GARDEN_TEST_TOKEN="+token)
	if out, err := contentCommand.CombinedOutput(); err != nil {
		t.Fatalf("scoped Runtime material content: %v %s", err, out)
	}
	if contentStatus, _ = contentRead(materialGrant.ID, "material:local"); contentStatus != http.StatusForbidden {
		t.Fatalf("metadata authority enabled content: %d", contentStatus)
	}
	if status, _ = materialRead(subtreeGrant.ID, contentGrant.ID, "product:gate", "job:gate", "material:local", grant.Purpose); status != http.StatusForbidden {
		t.Fatalf("content authority enabled metadata: %d", status)
	}
	inFlightContentGrant := contentGrant
	inFlightContentGrant.ID = "grant:content-in-flight"
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "create", inFlightContentGrant, clock); e != nil {
		t.Fatal(e)
	}
	contentChecks := 0
	contentHandler := api.ProductScopedResourceObservation{Verifier: verifier, People: people, Product: product, Tenant: tenant, MaterialRoot: materialRoot, Now: clock, CheckCredential: h.CheckCredential, CheckProductAuthority: h.CheckProductAuthority, CheckConnection: func(c context.Context, p auth.Principal, id, purpose string, at time.Time) error {
		contentChecks++
		if contentChecks == 2 {
			if _, err := governance.ManageGrant(ownerCtx, people, tenant, manager, "revoke", governance.Grant{ID: inFlightContentGrant.ID, TargetLedger: "product"}, clock); err != nil {
				return err
			}
		}
		return h.CheckConnection(c, p, id, purpose, at)
	}}
	contentQuery := url.Values{"product": {"product:gate"}, "node": {"job:gate"}, "material": {"material:local"}, "node_authority": {subtreeGrant.ID}, "material_authority": {inFlightContentGrant.ID}, "purpose": {grant.Purpose}}
	inFlightContentRequest := httptest.NewRequest(http.MethodGet, "/v1/product-material-content-observation?"+contentQuery.Encode(), nil)
	inFlightContentRequest.Header.Set("Authorization", "Bearer "+token)
	inFlightContentRequest.Header.Set("Garden-Connection", connection.ID)
	inFlightContentResponse := httptest.NewRecorder()
	contentHandler.ServeHTTP(inFlightContentResponse, inFlightContentRequest)
	if inFlightContentResponse.Code != http.StatusForbidden || strings.Contains(inFlightContentResponse.Body.String(), base64.StdEncoding.EncodeToString([]byte("synthetic authorised bytes"))) {
		t.Fatalf("in-flight revoked content disclosed: %d %s", inFlightContentResponse.Code, inFlightContentResponse.Body.String())
	}
	// Corrupt only the synthetic blob created by this test; integrity failure
	// must withhold all bytes rather than returning a partial result.
	if e = os.WriteFile(filepath.Join(materialRoot, digest), []byte("corrupt synthetic bytes"), 0600); e != nil {
		t.Fatal(e)
	}
	if contentStatus, contentBody = contentRead(contentGrant.ID, "material:local"); contentStatus != http.StatusServiceUnavailable || strings.Contains(contentBody, "corrupt") {
		t.Fatalf("corrupt content disclosed: %d %s", contentStatus, contentBody)
	}
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "revoke", governance.Grant{ID: contentGrant.ID, TargetLedger: "product"}, clock); e != nil {
		t.Fatal(e)
	}
	if contentStatus, _ = contentRead(contentGrant.ID, "material:local"); contentStatus != http.StatusForbidden {
		t.Fatalf("revoked content authority: %d", contentStatus)
	}
	for _, route := range []string{"materials?node=job:gate", "material-content?id=material:local", "context-history", "context-records", "node-history?id=job:gate"} {
		req, err := http.NewRequest(http.MethodGet, serviceOrigin+"/v1/ledgers/product/"+route, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Garden-Connection", connection.ID)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("separate Ledger alternate interface %s: %d", route, resp.StatusCode)
		}
	}
	for _, tc := range []struct{ nodeGrant, materialGrant, product, node, material, purpose string }{
		{entityGrant.ID, materialGrant.ID, "product:gate", "job:gate", "material:gate", grant.Purpose},
		{subtreeGrant.ID, "grant:missing", "product:gate", "job:gate", "material:gate", grant.Purpose},
		{subtreeGrant.ID, materialGrant.ID, "product:other", "job:gate", "material:gate", grant.Purpose},
		{subtreeGrant.ID, materialGrant.ID, "product:gate", "goal:gate", "material:gate", grant.Purpose},
		{subtreeGrant.ID, materialGrant.ID, "product:gate", "job:gate", "material:other", grant.Purpose},
		{subtreeGrant.ID, materialGrant.ID, "product:gate", "job:gate", "material:gate", "wrong-purpose"},
	} {
		if status, result = materialRead(tc.nodeGrant, tc.materialGrant, tc.product, tc.node, tc.material, tc.purpose); status != http.StatusForbidden && !(tc.materialGrant == "grant:missing" && status == http.StatusServiceUnavailable) {
			t.Fatalf("unexpected material disclosure for %+v: %d %s", tc, status, result)
		}
	}
	if _, err := governance.ResolveMaterialMetadataObservationGrant(context.Background(), people, materialGrant.ID, grant.Subject, "product:gate", "job:gate", "material:gate", grant.Purpose, now.Add(11*time.Minute)); !errors.Is(err, governance.ErrProductObservationDenied) {
		t.Fatalf("expired Material authority was not denied: %v", err)
	}
	// Exercise revocation after assembly but before the handler's final check.
	// This is a bounded check, not a guarantee against a later concurrent change.
	inFlightGrant := materialGrant
	inFlightGrant.ID = "grant:material-in-flight"
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "create", inFlightGrant, clock); e != nil {
		t.Fatal(e)
	}
	materialChecks := 0
	materialHandler := api.ProductScopedResourceObservation{Verifier: verifier, People: people, Product: product, Tenant: tenant, Now: clock, CheckCredential: h.CheckCredential, CheckProductAuthority: h.CheckProductAuthority, CheckConnection: func(c context.Context, p auth.Principal, id, purpose string, at time.Time) error {
		materialChecks++
		if materialChecks == 2 {
			if _, err := governance.ManageGrant(ownerCtx, people, tenant, manager, "revoke", governance.Grant{ID: inFlightGrant.ID, TargetLedger: "product"}, clock); err != nil {
				return err
			}
		}
		return h.CheckConnection(c, p, id, purpose, at)
	}}
	q := url.Values{"product": {"product:gate"}, "node": {"job:gate"}, "material": {"material:gate"}, "node_authority": {subtreeGrant.ID}, "material_authority": {inFlightGrant.ID}, "purpose": {grant.Purpose}}
	inFlightRequest := httptest.NewRequest(http.MethodGet, "/v1/product-material-observation?"+q.Encode(), nil)
	inFlightRequest.Header.Set("Authorization", "Bearer "+token)
	inFlightRequest.Header.Set("Garden-Connection", connection.ID)
	inFlightResponse := httptest.NewRecorder()
	materialHandler.ServeHTTP(inFlightResponse, inFlightRequest)
	if inFlightResponse.Code != http.StatusForbidden || strings.Contains(inFlightResponse.Body.String(), "Synthetic evidence") {
		t.Fatalf("in-flight revoked Material disclosed: %d %s", inFlightResponse.Code, inFlightResponse.Body.String())
	}
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "revoke", governance.Grant{ID: materialGrant.ID, TargetLedger: "product"}, clock); e != nil {
		t.Fatal(e)
	}
	if status, result = materialRead(subtreeGrant.ID, materialGrant.ID, "product:gate", "job:gate", "material:gate", grant.Purpose); status != http.StatusForbidden {
		t.Fatalf("revoked material grant: %d %s", status, result)
	}
	// Verify the scoped grant through the separately running Ledger process as
	// well as the in-process HTTP handler above.
	for _, tc := range []struct {
		authority, id string
		status        int
	}{
		{entityGrant.ID, "goal:gate", http.StatusOK},
		{entityGrant.ID, "job:gate", http.StatusForbidden},
		{subtreeGrant.ID, "job:gate", http.StatusOK},
		{subtreeGrant.ID, "product:gate", http.StatusForbidden},
	} {
		values := url.Values{"product": {"product:gate"}, "node": {tc.id}, "authority": {tc.authority}, "purpose": {grant.Purpose}}
		req, err := http.NewRequest(http.MethodGet, serviceOrigin+"/v1/product-observation?"+values.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Garden-Connection", connection.ID)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("separate Ledger scope %s %s: %d", tc.authority, tc.id, resp.StatusCode)
		}
	}
	explorerGrant := subtreeGrant
	explorerGrant.ID = "grant:explorer-subtree"
	explorerGrant.Purpose = "product-tree-navigation"
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "create", explorerGrant, clock); e != nil {
		t.Fatal(e)
	}
	explorerConnection := connection
	explorerConnection.ID = "connection:explorer"
	explorerConnection.Purpose = explorerGrant.Purpose
	if _, e = governance.ManageConnection(ownerCtx, people, tenant, manager, "issue", explorerConnection, clock); e != nil {
		t.Fatal(e)
	}
	explorer, e := filepath.Abs("../../components/registry/dist/domains/product/explorer-runtime-cli.js")
	if e != nil {
		t.Fatal(e)
	}
	explorerState := identityClientTempDir(t)
	explorerRequest := func(mode, policy, action string) (map[string]interface{}, error) {
		command := exec.Command("node", explorer)
		command.Env = append(os.Environ(), "GARDEN_EXPLORER_ACCESS_MODE="+mode, "GARDEN_SCOPED_PRODUCT=product:gate", "GARDEN_SCOPED_PARTICIPANT="+grant.Subject, "GARDEN_SCOPED_AUTHORITY="+explorerGrant.ID, "GARDEN_SCOPED_POLICY="+policy, "GARDEN_SCOPED_CONNECTION="+explorerConnection.ID, "GARDEN_TENANT="+tenant, "GARDEN_PRODUCT_API="+serviceOrigin, "GARDEN_EXPLORER_STATE_DIR="+explorerState, "GARDEN_PARTICIPANT_TOKEN="+token, "GARDEN_PARTICIPANT_PROOF_COMMAND=", "GARDEN_PARTICIPANT_KEY=", "GARDEN_PARTICIPANT_BINDING=")
		command.Stdin = strings.NewReader(`{"action":"` + action + `","reference":{"tenant":"` + tenant + `","ledger":"product","id":"goal:gate"},"purpose":"product-tree-navigation"}`)
		output, err := command.Output()
		var value map[string]interface{}
		if json.Unmarshal(output, &value) != nil {
			return nil, fmt.Errorf("Explorer output invalid")
		}
		return value, err
	}
	value, err := explorerRequest("scoped", governance.ProductSubtreeObservationPolicyVersion, "navigation")
	if err != nil || value["state"] != "fresh" {
		t.Fatalf("scoped Explorer Runtime unavailable: %v %v", value, err)
	}
	bodyValue, ok := value["value"].(map[string]interface{})
	if !ok || bodyValue["accessMode"] != "scoped" || bodyValue["expectedPolicy"] != governance.ProductSubtreeObservationPolicyVersion || bodyValue["disclosure"] == nil {
		t.Fatal("scoped Explorer omitted disclosure provenance")
	}
	detail, err := explorerRequest("scoped", governance.ProductSubtreeObservationPolicyVersion, "record")
	detailBody, ok := detail["value"].(map[string]interface{})
	if err != nil || detail["state"] != "fresh" || !ok || detailBody["associationsState"] != "unavailable" || detailBody["disclosure"] == nil {
		t.Fatalf("scoped detail misrepresented unavailable associations: %v %v", detail, err)
	}
	if denied, _ := explorerRequest("scoped", governance.ProductObservationPolicyVersion, "navigation"); denied["state"] != "unavailable" {
		t.Fatalf("Explorer accepted incorrect policy: %v", denied)
	}
	if missing, _ := explorerRequest("", governance.ProductSubtreeObservationPolicyVersion, "navigation"); missing["state"] != "unavailable" {
		t.Fatalf("Explorer silently chose legacy access: %v", missing)
	}
	// An independently implemented Runtime client must consume the actual
	// authenticated HTTP boundary, not a static snapshot or direct SQL.
	client, e := filepath.Abs("../../components/registry/dist/domains/product/scoped-observation-runtime.js")
	if e != nil {
		t.Fatal(e)
	}
	interests, e := filepath.Abs("../../components/registry/dist/core/runtime-store/interests.js")
	if e != nil {
		t.Fatal(e)
	}
	mcp, e := filepath.Abs("../../components/registry/dist/domains/product/scoped-observation-mcp.js")
	if e != nil {
		t.Fatal(e)
	}
	sdkClient, e := filepath.Abs("../../components/registry/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js")
	if e != nil {
		t.Fatal(e)
	}
	sdkMemory, e := filepath.Abs("../../components/registry/node_modules/@modelcontextprotocol/sdk/dist/esm/inMemory.js")
	if e != nil {
		t.Fatal(e)
	}
	mcpHTTP, e := filepath.Abs("../../components/registry/dist/domains/product/scoped-observation-mcp-http.js")
	if e != nil {
		t.Fatal(e)
	}
	mcpAuth, e := filepath.Abs("../../components/registry/dist/domains/product/scoped-observation-mcp-auth.js")
	if e != nil {
		t.Fatal(e)
	}
	sdkHTTP, e := filepath.Abs("../../components/registry/node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(client); e != nil {
		t.Fatalf("build Registry before this integration test: %v", e)
	}
	state, e := os.MkdirTemp("", "garden-scoped-runtime-")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(state, "session-marker"), []byte("isolated scoped Runtime test\n"), 0600); e != nil {
		t.Fatal(e)
	}
	t.Logf("retained scoped Runtime test state: %s", state)
	program := `
import { ScopedObservationRuntime } from process.env.GARDEN_TEST_CLIENT;
import { LocalInterests } from process.env.GARDEN_TEST_INTERESTS;
const config={tenant:process.env.GARDEN_TEST_TENANT,product:'product:gate',participant:'software:reader',purpose:'review-gate',authority:'grant:gate-view',expectedPolicy:'garden.product.observe.v1',connection:'connection:reader',origin:process.env.GARDEN_TEST_ORIGIN};
const transport=(url,init)=>fetch(url,{...init,headers:{...init.headers,Authorization:'Bearer '+process.env.GARDEN_TEST_TOKEN}});
const runtime=new ScopedObservationRuntime(config,new LocalInterests(process.env.GARDEN_TEST_STATE,config.participant),transport);
const result=await runtime.acquire('product:gate',new Date(Date.now()+60000));
if(result.state!=='fresh'||result.value.node.id!=='product:gate'||result.value.children.length!==1||result.value.children[0].id!=='goal:gate')process.exit(1);
await runtime.release('product:gate');
const narrow=new ScopedObservationRuntime({...config,authority:'grant:goal-subtree',expectedPolicy:'garden.product.observe.v2'},new LocalInterests(process.env.GARDEN_TEST_STATE,config.participant),transport);
const selected=await narrow.acquire('goal:gate',new Date(Date.now()+60000));
if(selected.state!=='fresh'||selected.value.node.id!=='goal:gate'||selected.value.children.length!==1||selected.value.children[0].id!=='job:gate')process.exit(6);
const child=await narrow.acquire('job:gate',new Date(Date.now()+60000));if(child.state!=='fresh')process.exit(7);
const outside=await narrow.acquire('product:gate',new Date(Date.now()+60000));if(outside.state!=='restricted')process.exit(8);
await narrow.release('goal:gate');await narrow.release('job:gate');await narrow.release('product:gate');
const {createScopedObservationMcp}=await import(process.env.GARDEN_TEST_MCP);
const {Client}=await import(process.env.GARDEN_TEST_SDK_CLIENT);
const {InMemoryTransport}=await import(process.env.GARDEN_TEST_SDK_MEMORY);
const server=createScopedObservationMcp(runtime,'product:gate'); const client=new Client({name:'independent-fixture',version:'1'});
const [a,b]=InMemoryTransport.createLinkedPair(); await Promise.all([server.connect(a),client.connect(b)]);
const tools=await client.listTools(); if(tools.tools.length!==1||tools.tools[0].name!=='read_product_context')process.exit(2);
const response=await client.callTool({name:'read_product_context',arguments:{}}); if(response.isError)process.exit(3);
const content=JSON.parse(response.content[0].text); if(content.node.id!=='product:gate'||content.children[0].id!=='goal:gate')process.exit(4);
await client.close();await server.close();
const {createServer}=await import('node:http');
const {createScopedObservationHttpHandler}=await import(process.env.GARDEN_TEST_MCP_HTTP);
const {createObservationBearerAuthenticator}=await import(process.env.GARDEN_TEST_MCP_AUTH);
const {StreamableHTTPClientTransport}=await import(process.env.GARDEN_TEST_SDK_HTTP);
let handler;const gateway=createServer((req,res)=>{void handler(req,res)});
await new Promise(resolve=>gateway.listen(0,'127.0.0.1',resolve));
const host='127.0.0.1:'+gateway.address().port;
const authenticate=createObservationBearerAuthenticator(config,()=>new LocalInterests(process.env.GARDEN_TEST_STATE,config.participant));
handler=createScopedObservationHttpHandler(authenticate,[host]);
const unauthenticated=await fetch('http://'+host+'/mcp',{method:'POST',body:'{}'});if(unauthenticated.status!==401)process.exit(6);
const forged=await fetch('http://'+host+'/mcp',{method:'POST',headers:{Authorization:'Bearer forged'},body:'{}'});if(forged.status!==401)process.exit(7);
const remote=new Client({name:'independent-http-fixture',version:'1'});
const httpTransport=new StreamableHTTPClientTransport(new URL('http://'+host+'/mcp'),{requestInit:{headers:{Authorization:'Bearer '+process.env.GARDEN_TEST_TOKEN}}});
await remote.connect(httpTransport);const remoteResult=await remote.callTool({name:'read_product_context',arguments:{}});
if(remoteResult.isError||JSON.parse(remoteResult.content[0].text).node.id!=='product:gate')process.exit(5);
await remote.close();await new Promise(resolve=>gateway.close(resolve));
`
	// Dynamic import accepts the test's concrete file paths without shell interpolation.
	program = strings.ReplaceAll(program, "import { ScopedObservationRuntime } from process.env.GARDEN_TEST_CLIENT;", "const { ScopedObservationRuntime } = await import(process.env.GARDEN_TEST_CLIENT);")
	program = strings.ReplaceAll(program, "import { LocalInterests } from process.env.GARDEN_TEST_INTERESTS;", "const { LocalInterests } = await import(process.env.GARDEN_TEST_INTERESTS);")
	command := exec.Command("node", "--input-type=module", "-e", program)
	command.Env = append(os.Environ(), "GARDEN_TEST_CLIENT="+client, "GARDEN_TEST_INTERESTS="+interests, "GARDEN_TEST_MCP="+mcp, "GARDEN_TEST_SDK_CLIENT="+sdkClient, "GARDEN_TEST_SDK_MEMORY="+sdkMemory, "GARDEN_TEST_MCP_HTTP="+mcpHTTP, "GARDEN_TEST_MCP_AUTH="+mcpAuth, "GARDEN_TEST_SDK_HTTP="+sdkHTTP, "GARDEN_TEST_TENANT="+tenant, "GARDEN_TEST_ORIGIN="+serviceOrigin, "GARDEN_TEST_TOKEN="+token, "GARDEN_TEST_STATE="+state)
	if out, e := command.CombinedOutput(); e != nil {
		t.Fatalf("scoped Runtime HTTP consumption: %v %s", e, out)
	}
	// Exercise the same MCP path using a separately verified OIDC access token
	// and a People Ledger issuer/subject binding. The issuer is synthetic and
	// does not establish a real ChatGPT OAuth flow or client attribution.
	issuer, signingKey := identityOIDCProvider(t)
	binding := governance.IdentityBinding{ID: "binding:mcp-reader", Issuer: issuer, Subject: "subject:reader", Participant: grant.Subject, AllowedScopes: []string{"ledger.observe-product:product"}, EffectiveFrom: now.Add(-2 * time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, e = governance.ManageIdentityBinding(ownerCtx, people, tenant, manager, "product", "issue", binding, clock); e != nil {
		t.Fatal(e)
	}
	oidcToken := identityOIDCToken(t, signingKey, issuer, "garden-api", binding.Subject, now, "ledger.observe-product:product", "forged-claim", "forged-tenant")
	oidcChild := exec.Command(executable)
	oidcChild.Env = append(os.Environ(), "GARDEN_TARGET_DSN="+td, "GARDEN_PEOPLE_DSN="+pd, "GARDEN_DECISION_DSN="+dd, "GARDEN_TENANT="+tenant, "GARDEN_LEDGER_ID=product", "GARDEN_AUTH_MODE=oidc", "GARDEN_AUTH_ED25519_PUBLIC_BASE64=", "GARDEN_AUTH_KEY_BASE64=", "GARDEN_ISSUER="+issuer, "GARDEN_AUDIENCE=garden-api", "GARDEN_CONNECTION_REQUIRED=1", "GARDEN_PRODUCT_OBSERVATION=1", "GARDEN_BIND=127.0.0.1:0")
	oidcOut, e := oidcChild.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	var oidcErrors bytes.Buffer
	oidcChild.Stderr = &oidcErrors
	if e = oidcChild.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = oidcChild.Process.Kill(); _ = oidcChild.Wait() })
	oidcLine, e := bufio.NewReader(oidcOut).ReadString('\n')
	if e != nil || !strings.HasPrefix(oidcLine, "listening ") {
		t.Fatalf("OIDC Ledger start: %v %s", e, oidcErrors.String())
	}
	oidcOrigin := "http://" + strings.TrimSpace(strings.TrimPrefix(oidcLine, "listening "))
	oidcState, e := os.MkdirTemp("", "garden-scoped-oidc-runtime-")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(oidcState, "session-marker"), []byte("isolated scoped OIDC Runtime test\n"), 0600); e != nil {
		t.Fatal(e)
	}
	t.Logf("retained scoped OIDC Runtime test state: %s", oidcState)
	oidcCommand := exec.Command("node", "--input-type=module", "-e", program)
	oidcCommand.Env = append(os.Environ(), "GARDEN_TEST_CLIENT="+client, "GARDEN_TEST_INTERESTS="+interests, "GARDEN_TEST_MCP="+mcp, "GARDEN_TEST_SDK_CLIENT="+sdkClient, "GARDEN_TEST_SDK_MEMORY="+sdkMemory, "GARDEN_TEST_MCP_HTTP="+mcpHTTP, "GARDEN_TEST_MCP_AUTH="+mcpAuth, "GARDEN_TEST_SDK_HTTP="+sdkHTTP, "GARDEN_TEST_TENANT="+tenant, "GARDEN_TEST_ORIGIN="+oidcOrigin, "GARDEN_TEST_TOKEN="+oidcToken, "GARDEN_TEST_STATE="+oidcState)
	if out, err := oidcCommand.CombinedOutput(); err != nil {
		t.Fatalf("scoped OIDC MCP consumption: %v %s", err, out)
	}
	if _, e = governance.ManageIdentityBinding(ownerCtx, people, tenant, manager, "product", "revoke", binding, clock); e != nil {
		t.Fatal(e)
	}
	oidcValues := url.Values{"product": {grant.TargetResource}, "node": {grant.TargetResource}, "authority": {grant.ID}, "purpose": {grant.Purpose}}
	oidcRequest, e := http.NewRequest(http.MethodGet, oidcOrigin+"/v1/product-observation?"+oidcValues.Encode(), nil)
	if e != nil {
		t.Fatal(e)
	}
	oidcRequest.Header.Set("Authorization", "Bearer "+oidcToken)
	oidcRequest.Header.Set("Garden-Connection", connection.ID)
	oidcResponse, e := http.DefaultClient.Do(oidcRequest)
	if e != nil {
		t.Fatal(e)
	}
	oidcResponse.Body.Close()
	if oidcResponse.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked external identity: %d", oidcResponse.StatusCode)
	}
	badAuthority := h
	badAuthority.CheckProductAuthority = func(context.Context, *store.PostgresStore, string) error { return errors.New("wrong authority") }
	badServer := httptest.NewServer(badAuthority)
	defer badServer.Close()
	badValues := url.Values{"product": {grant.TargetResource}, "node": {grant.TargetResource}, "authority": {grant.ID}, "purpose": {grant.Purpose}}
	badRequest, e := http.NewRequest(http.MethodGet, badServer.URL+"/v1/product-observation?"+badValues.Encode(), nil)
	if e != nil {
		t.Fatal(e)
	}
	badRequest.Header.Set("Authorization", "Bearer "+token)
	badRequest.Header.Set("Garden-Connection", connection.ID)
	badResponse, e := http.DefaultClient.Do(badRequest)
	if e != nil {
		t.Fatal(e)
	}
	badResponse.Body.Close()
	if badResponse.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("invalid Ledger authority: %d", badResponse.StatusCode)
	}
	for _, tc := range []struct{ root, id, purpose, token string }{{grant.TargetResource, "product:other", grant.Purpose, token}, {"product:other", "product:other", grant.Purpose, token}, {grant.TargetResource, "node:missing", grant.Purpose, token}, {grant.TargetResource, grant.TargetResource, "other-purpose", token}} {
		if code, _ := get(tc.root, tc.id, tc.purpose, tc.token); code != http.StatusForbidden {
			t.Fatalf("unexpected disclosure response %d", code)
		}
	}
	if code, _ := get(grant.TargetResource, grant.TargetResource, grant.Purpose, "invalid"); code != http.StatusUnauthorized {
		t.Fatalf("invalid token: %d", code)
	}
	// A credential scoped to this interface must not grant the legacy broad API.
	for _, route := range []string{"node", "relationships", "materials", "material-content", "operation", "node-history", "context-history", "context-records", "context-navigation", "identity-audit", "plan-outcome", "lifecycle", "plan", "apply"} {
		legacy := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/v1/ledgers/product/"+route+"?id=product:other", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: svc, Store: product, Tenant: tenant}}}.ServeHTTP(legacy, req)
		if legacy.Code != http.StatusForbidden {
			t.Fatalf("legacy %s bypass: %d", route, legacy.Code)
		}
	}
	// Revoke after the first authority check but before the response. The
	// second check must withhold the already assembled content.
	checks := 0
	checkConnection := h.CheckConnection
	h.CheckConnection = func(c context.Context, p auth.Principal, id, purpose string, at time.Time) error {
		checks++
		if checks == 2 {
			if _, err := governance.ManageGrant(ownerCtx, people, tenant, manager, "revoke", governance.Grant{ID: grant.ID, TargetLedger: "product"}, clock); err != nil {
				return err
			}
		}
		return checkConnection(c, p, id, purpose, at)
	}
	second := httptest.NewServer(h)
	defer second.Close()
	values := url.Values{"product": {grant.TargetResource}, "node": {grant.TargetResource}, "authority": {grant.ID}, "purpose": {grant.Purpose}}
	between, e := http.NewRequest(http.MethodGet, second.URL+"/v1/product-observation?"+values.Encode(), nil)
	if e != nil {
		t.Fatal(e)
	}
	between.Header.Set("Authorization", "Bearer "+token)
	between.Header.Set("Garden-Connection", connection.ID)
	response, e := http.DefaultClient.Do(between)
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("revocation between checks: %d", response.StatusCode)
	}
	if code, _ := get(grant.TargetResource, grant.TargetResource, grant.Purpose, token); code != http.StatusForbidden {
		t.Fatalf("revoked grant: %d", code)
	}
}
