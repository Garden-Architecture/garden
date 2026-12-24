package integration

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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
	"garden.local/architecture/internal/organisationledger"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/store"
)

func TestOrganisationEntityObservationIsExactAndReadOnly(t *testing.T) {
	_, pd := database(t)
	_, od := database(t)
	_, dd := database(t)
	open := func(dsn string) *store.PostgresStore {
		s, e := store.NewPostgresStore(dsn)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	people, org := open(pd), open(od)
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	tenant := "tenant.org-observe"
	owner, ownerCtx := seedIdentityOwner(t, people, tenant, "organisation", now)
	seedIdentityParticipant(t, people, ownerCtx, owner.Participant, tenant, "software:reader")
	manager := seedManagerGrant(t, people, ownerCtx, owner.Participant, tenant, "organisation", now)
	if e := ledgeridentity.BindNew(ownerCtx, org, ledgeridentity.Identity{Tenant: tenant, Ledger: "organisation", Validator: organisationledger.ValidatorID}, now); e != nil {
		t.Fatal(e)
	}
	goal := func(id, outcome string) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": id, "meta": map[string]interface{}{"ledger_id": "organisation", "resource_type": "organisation-goal", "schema_version": "1.0.0", "data": map[string]interface{}{"outcome": outcome}}}}
	}
	service := kernel.NewServiceWithValidators(org, planner.NewPlanner(org, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil }, map[string]kernel.ValidateEffect{organisationledger.ValidatorID: organisationledger.Validator(tenant)})
	plan, e := service.Plan(context.Background(), kernel.PlanRequest{ActorID: "fixture", Intents: []domain.Intent{goal("goal:allowed", "Allowed outcome"), goal("goal:other", "Secret outcome")}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = service.Apply(context.Background(), kernel.ApplyRequest{ActorID: "fixture", PlanID: plan.ID, PlanHash: plan.Hash}); e != nil {
		t.Fatal(e)
	}
	grant := governance.Grant{ID: "grant:org-goal", Subject: "software:reader", Permission: "observe-entity", TargetLedger: "organisation", TargetResource: "goal:allowed", Purpose: "review", PolicyVersion: governance.OrganisationEntityObservationPolicyVersion, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "create", grant, clock); e != nil {
		t.Fatal(e)
	}
	connection := governance.Connection{ID: "connection:org-reader", Participant: grant.Subject, TargetLedger: "organisation", Purpose: grant.Purpose, Actions: []string{"read"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, e = governance.ManageConnection(ownerCtx, people, tenant, manager, "issue", connection, clock); e != nil {
		t.Fatal(e)
	}
	public, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	principal := auth.Principal{CredentialID: "credential:org-reader", Subject: "reader", Participant: grant.Subject, Tenant: tenant, Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.observe-entity:organisation"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	credential := governance.Credential{ID: principal.CredentialID, Subject: principal.Subject, Participant: principal.Participant, Issuer: principal.Issuer, Audience: principal.Audience, AllowedScopes: principal.Scopes, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	if _, e = governance.ManageCredential(ownerCtx, people, tenant, manager, "organisation", "issue", credential, clock); e != nil {
		t.Fatal(e)
	}
	token, e := auth.SignEd25519(principal, private)
	if e != nil {
		t.Fatal(e)
	}
	verifier := auth.Verifier{PublicKey: public, Issuer: principal.Issuer, Audience: principal.Audience, Now: clock}
	handler := api.OrganisationObservation{Verifier: verifier, People: people, Organisation: org, Tenant: tenant, Now: clock, CheckCredential: func(c context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(c, people, p, "organisation", at)
	}, CheckConnection: func(c context.Context, p auth.Principal, id, purpose string, at time.Time) error {
		_, err := governance.CheckConnection(c, people, p, id, "organisation", purpose, "read", at)
		return err
	}, CheckOrganisationAuthority: func(c context.Context, s *store.PostgresStore, tenant string) error {
		return ledgeridentity.Require(c, s, ledgeridentity.Identity{Tenant: tenant, Ledger: "organisation", Validator: organisationledger.ValidatorID})
	}}
	request := func(id, purpose string) *httptest.ResponseRecorder {
		q := url.Values{"node": {id}, "authority": {grant.ID}, "purpose": {purpose}}
		r := httptest.NewRequest(http.MethodGet, "/v1/organisation-observation?"+q.Encode(), nil)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Garden-Connection", connection.ID)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	allowed := request("goal:allowed", "review")
	if allowed.Code != http.StatusOK || !strings.Contains(allowed.Body.String(), "Allowed outcome") || strings.Contains(allowed.Body.String(), "Secret outcome") {
		t.Fatalf("allowed entity: %d %s", allowed.Code, allowed.Body.String())
	}
	for _, tc := range []struct{ id, purpose string }{{"goal:other", "review"}, {"goal:allowed", "other"}, {"goal:missing", "review"}} {
		if got := request(tc.id, tc.purpose).Code; got != http.StatusForbidden {
			t.Fatalf("restricted entity: %d", got)
		}
	}
	executable := filepath.Join(identityClientTempDir(t), "garden-ledger")
	build := exec.Command("go", "build", "-o", executable, "./cmd/garden-ledger")
	build.Dir = "../.."
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build Ledger: %v %s", err, output)
	}
	child := exec.Command(executable)
	child.Env = append(os.Environ(), "GARDEN_TARGET_DSN="+od, "GARDEN_PEOPLE_DSN="+pd, "GARDEN_DECISION_DSN="+dd, "GARDEN_TENANT="+tenant, "GARDEN_LEDGER_ID=organisation", "GARDEN_ISSUER="+principal.Issuer, "GARDEN_AUDIENCE="+principal.Audience, "GARDEN_AUTH_ED25519_PUBLIC_BASE64="+base64.StdEncoding.EncodeToString(public), "GARDEN_CONNECTION_REQUIRED=1", "GARDEN_ORGANISATION_OBSERVATION=1", "GARDEN_BIND=127.0.0.1:0")
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "listening ") {
		t.Fatalf("Organisation Ledger start: %v %q", err, line)
	}
	origin := "http://" + strings.TrimSpace(strings.TrimPrefix(line, "listening "))
	checkService := func(id string, status int) {
		t.Helper()
		q := url.Values{"node": {id}, "authority": {grant.ID}, "purpose": {grant.Purpose}}
		r, err := http.NewRequest(http.MethodGet, origin+"/v1/organisation-observation?"+q.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Garden-Connection", connection.ID)
		response, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != status {
			t.Fatalf("separate Organisation service: %d", response.StatusCode)
		}
	}
	checkService("goal:allowed", http.StatusOK)
	checkService("goal:other", http.StatusForbidden)
	client, err := filepath.Abs("../../components/registry/dist/domains/organisation/scoped-observation-runtime.js")
	if err != nil {
		t.Fatal(err)
	}
	interests, err := filepath.Abs("../../components/registry/dist/core/runtime-store/interests.js")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(client); err != nil {
		t.Fatalf("build Registry before integration test: %v", err)
	}
	state, err := os.MkdirTemp("", "garden-org-scoped-runtime-")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(state, "session-marker"), []byte("isolated scoped Organisation Runtime test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("retained scoped Organisation Runtime test state: %s", state)
	program := `
const {ScopedOrganisationObservationRuntime}=await import(process.env.GARDEN_TEST_CLIENT);
const {LocalInterests}=await import(process.env.GARDEN_TEST_INTERESTS);
const config={tenant:process.env.GARDEN_TEST_TENANT,participant:'software:reader',purpose:'review',authority:'grant:org-goal',expectedPolicy:'garden.organisation.entity-observe.v1',connection:'connection:org-reader',origin:process.env.GARDEN_TEST_ORIGIN};
const transport=(url,init)=>fetch(url,{...init,headers:{...init.headers,Authorization:'Bearer '+process.env.GARDEN_TEST_TOKEN}});
const runtime=new ScopedOrganisationObservationRuntime(config,new LocalInterests(process.env.GARDEN_TEST_STATE,config.participant),transport);
const result=await runtime.acquire('goal:allowed',new Date(Date.now()+60000));
if(result.state!=='fresh'||result.value.node.id!=='goal:allowed'||result.value.node.attributes.outcome!=='Allowed outcome')process.exit(1);
const denied=await runtime.acquire('goal:other',new Date(Date.now()+60000));if(denied.state!=='restricted')process.exit(2);
await runtime.release('goal:allowed');await runtime.release('goal:other');
`
	command := exec.Command("node", "--input-type=module", "-e", program)
	command.Env = append(os.Environ(), "GARDEN_TEST_CLIENT="+client, "GARDEN_TEST_INTERESTS="+interests, "GARDEN_TEST_TENANT="+tenant, "GARDEN_TEST_ORIGIN="+origin, "GARDEN_TEST_TOKEN="+token, "GARDEN_TEST_STATE="+state)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("scoped Organisation Runtime: %v %s", err, output)
	}
	for _, route := range []string{"node", "relationships", "materials", "material-content", "operation", "node-history", "context-history", "context-records", "context-navigation", "plan", "apply"} {
		r := httptest.NewRequest(http.MethodGet, "/v1/ledgers/organisation/"+route+"?id=goal:other", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"organisation": {Service: service, Store: org, Tenant: tenant}}}.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("broad %s route: %d", route, w.Code)
		}
	}
	if _, e = governance.ManageGrant(ownerCtx, people, tenant, manager, "revoke", governance.Grant{ID: grant.ID, TargetLedger: "organisation"}, clock); e != nil {
		t.Fatal(e)
	}
	if got := request("goal:allowed", "review").Code; got != http.StatusForbidden {
		t.Fatalf("revoked entity grant: %d", got)
	}
	checkService("goal:allowed", http.StatusForbidden)
}
