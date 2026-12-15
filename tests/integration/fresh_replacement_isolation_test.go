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
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
)

// Uses exclusively synthetic tenants, Plans, keys and databases. It does not
// establish continuity of a restored or cloned Ledger with the same identity.
func TestFreshAuthorityRejectsOldSyntheticPlansAndCredentials(t *testing.T) {
	type fixture struct {
		tenant                                 string
		peopleDSN, decisionDSN, targetDSN, url string
		public                                 ed25519.PublicKey
		private                                ed25519.PrivateKey
		people, decisions, target              *store.PostgresStore
		service                                kernel.Service
		owner                                  context.Context
		principal                              auth.Principal
		token                                  string
		server                                 *httptest.Server
		identity                               ledgeridentity.Identity
	}
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	create := func(tenant string) *fixture {
		t.Helper()
		_, pd := database(t)
		_, dd := database(t)
		_, td := database(t)
		open := func(dsn string) *store.PostgresStore {
			t.Helper()
			s, e := store.NewPostgresStore(dsn)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { s.Close() })
			return s
		}
		f := &fixture{tenant: tenant, people: open(pd), decisions: open(dd), target: open(td), identity: ledgeridentity.Identity{Tenant: tenant, Ledger: "product", Validator: productledger.ValidatorID}}
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		f.private = priv
		f.public = pub
		f.peopleDSN, f.decisionDSN, f.targetDSN = pd, dd, td
		principal := func(id string, scopes []string) auth.Principal {
			return auth.Principal{Subject: id, Participant: id, Tenant: tenant, Issuer: "fixture-" + tenant, Audience: "garden-" + tenant, Scopes: scopes, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
		}
		sign := func(p auth.Principal) string {
			t.Helper()
			x, e := auth.SignEd25519(p, priv)
			if e != nil {
				t.Fatal(e)
			}
			return x
		}
		owner := principal("person:owner", []string{"garden.genesis", "people.grant", "decision.approve"})
		verifier := auth.Verifier{PublicKey: pub, Issuer: owner.Issuer, Audience: owner.Audience, Now: clock}
		f.owner, e = verifier.Authenticate(context.Background(), sign(owner), "garden.genesis")
		if e != nil {
			t.Fatal(e)
		}
		if _, e = genesis.Establish(f.owner, f.people, genesis.Spec{TenantID: tenant, LedgerID: "people", OwnerID: owner.Participant, AuthorityUntil: now.Add(2 * time.Hour)}, clock); e != nil {
			t.Fatal(e)
		}
		if e = ledgeridentity.BindNew(f.owner, f.target, f.identity, now); e != nil {
			t.Fatal(e)
		}
		for _, g := range []governance.Grant{
			{ID: "grant:manager", Subject: owner.Participant, Permission: "manage", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Hour)},
			{ID: "grant:approver", Subject: owner.Participant, Permission: "approve", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Hour)},
			{ID: "grant:executor", Subject: "software:developer", Permission: "execute", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Hour)},
		} {
			if _, e = governance.CreateGrant(f.owner, f.people, tenant, g, clock); e != nil {
				t.Fatal(e)
			}
		}
		f.principal = principal("software:developer", []string{"ledger.read:product", "ledger.plan", "ledger.apply"})
		credential := governance.Credential{ID: "credential:developer", Subject: f.principal.Subject, Participant: f.principal.Participant, Issuer: f.principal.Issuer, Audience: f.principal.Audience, AllowedScopes: f.principal.Scopes, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Hour)}
		if _, e = governance.ManageCredential(f.owner, f.people, tenant, "grant:manager", "product", "issue", credential, clock); e != nil {
			t.Fatal(e)
		}
		f.principal.CredentialID = credential.ID
		f.token = sign(f.principal)
		check := func(c context.Context, p auth.Principal, at time.Time) error {
			return governance.CheckCredential(c, f.people, p, "product", at)
		}
		verifier.CheckCredential = check
		sources := gardengate.LedgerSources{People: f.people, Decisions: f.decisions, TargetLedger: "product", Now: clock}
		gate := gardengate.PrincipalGate{Tenant: tenant, Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: clock}, CheckCredential: check}
		f.service = kernel.NewServiceWithValidators(f.target, planner.NewPlanner(f.target, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize, map[string]kernel.ValidateEffect{productledger.ValidatorID: productledger.ValidateEffect})
		f.server = httptest.NewServer(api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: f.service, Store: f.target, Tenant: tenant}}})
		t.Cleanup(f.server.Close)
		f.url = f.server.URL
		return f
	}
	old := create("garden.synthetic.old")
	fresh := create("garden.synthetic.replacement")
	// The replacement is also served by the actual Ledger executable in an
	// independent process, not just a test handler in this process.
	directory := identityClientTempDir(t)
	executable := filepath.Join(directory, "garden-ledger")
	build := exec.Command("go", "build", "-o", executable, "./cmd/garden-ledger")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build replacement service: %v %s", err, out)
	}
	startFresh := func() (*exec.Cmd, string) {
		t.Helper()
		child := exec.Command(executable)
		child.Env = append(os.Environ(), "GARDEN_TARGET_DSN="+fresh.targetDSN, "GARDEN_PEOPLE_DSN="+fresh.peopleDSN, "GARDEN_DECISION_DSN="+fresh.decisionDSN, "GARDEN_TENANT="+fresh.tenant, "GARDEN_LEDGER_ID=product", "GARDEN_ISSUER="+fresh.principal.Issuer, "GARDEN_AUDIENCE="+fresh.principal.Audience, "GARDEN_AUTH_ED25519_PUBLIC_BASE64="+base64.StdEncoding.EncodeToString(fresh.public), "GARDEN_BIND=127.0.0.1:0")
		stdout, err := child.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		child.Stderr = &stderr
		if err = child.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "listening ") {
			t.Fatalf("replacement service start: %v %s", err, stderr.String())
		}
		return child, "http://" + strings.TrimSpace(strings.TrimPrefix(line, "listening "))
	}
	child, address := startFresh()
	fresh.url = address
	if e := ledgeridentity.Require(context.Background(), old.target, fresh.identity); e == nil {
		t.Fatal("old storage accepted as replacement identity")
	}
	post := func(f *fixture, token, path string, body interface{}) (int, map[string]interface{}) {
		t.Helper()
		b, e := json.Marshal(body)
		if e != nil {
			t.Fatal(e)
		}
		q, e := http.NewRequest(http.MethodPost, f.url+"/v1/ledgers/product/"+path, bytes.NewReader(b))
		if e != nil {
			t.Fatal(e)
		}
		q.Header.Set("Authorization", "Bearer "+token)
		res, e := http.DefaultClient.Do(q)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		var out map[string]interface{}
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}
	intent := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "product:example", "title": "Synthetic Product", "meta": map[string]interface{}{"ledger_id": "product", "resource_type": "product", "schema_version": "1.0.0", "data": map[string]interface{}{"description": "Synthetic fixture", "purpose": "Test replacement isolation"}}}}
	status, oldPlan := post(old, old.token, "plan", map[string]interface{}{"intents": []domain.Intent{intent}})
	if status != 200 {
		t.Fatalf("old synthetic plan: %d %v", status, oldPlan)
	}
	oldID, oldHash := oldPlan["id"].(string), oldPlan["hash"].(string)
	if _, e := governance.Approve(old.owner, old.people, old.decisions, old.tenant, "grant:approver", "product", "approval:old", oldID, oldHash, old.principal.Participant, "grant:executor", now.Add(20*time.Minute), clock); e != nil {
		t.Fatal(e)
	}
	applyOld := map[string]string{"plan_id": oldID, "plan_hash": oldHash, "approval_id": "approval:old"}
	// Even if old claims are rewritten to name the replacement, the old
	// signing key does not authenticate there; the converse is also denied.
	forged := fresh.principal
	oldKeyToken, err := auth.SignEd25519(forged, old.private)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := post(fresh, oldKeyToken, "apply", applyOld); status != http.StatusForbidden {
		t.Fatal("old signing key accepted by replacement")
	}
	if status, _ := post(old, fresh.token, "apply", applyOld); status != http.StatusForbidden {
		t.Fatal("replacement credential accepted by old authority")
	}
	if status, _ := post(fresh, old.token, "apply", applyOld); status != http.StatusForbidden {
		t.Fatal("old credential accepted by replacement")
	}
	if status, _ := post(fresh, fresh.token, "apply", applyOld); status != http.StatusBadRequest {
		t.Fatal("old Plan accepted by replacement")
	}
	status, newPlan := post(fresh, fresh.token, "plan", map[string]interface{}{"intents": []domain.Intent{intent}})
	if status != 200 {
		t.Fatalf("fresh synthetic plan: %d %v", status, newPlan)
	}
	id, hash := newPlan["id"].(string), newPlan["hash"].(string)
	if status, _ := post(fresh, fresh.token, "apply", map[string]string{"plan_id": id, "plan_hash": hash, "approval_id": "approval:old"}); status != http.StatusBadRequest {
		t.Fatal("old approval accepted by replacement")
	}
	if pos, e := fresh.target.ResolveAsOf(context.Background(), domain.AsOf{}); e != nil || pos != 0 {
		t.Fatalf("fresh target changed after denial: %d %v", pos, e)
	}
	if _, e := governance.Approve(fresh.owner, fresh.people, fresh.decisions, fresh.tenant, "grant:approver", "product", "approval:fresh", id, hash, fresh.principal.Participant, "grant:executor", now.Add(20*time.Minute), clock); e != nil {
		t.Fatal(e)
	}
	status, result := post(fresh, fresh.token, "apply", map[string]string{"plan_id": id, "plan_hash": hash, "approval_id": "approval:fresh"})
	if status != 200 || result["plan_id"] != id || result["plan_hash"] != hash {
		t.Fatalf("fresh effect: %d %v", status, result)
	}
	if pos, e := old.target.ResolveAsOf(context.Background(), domain.AsOf{}); e != nil || pos != 0 {
		t.Fatalf("old target unexpectedly changed: %d %v", pos, e)
	}
	if err := child.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err != nil {
		t.Fatalf("replacement shutdown: %v", err)
	}
	_, fresh.url = startFresh()
	request, err := http.NewRequest(http.MethodGet, fresh.url+"/v1/ledgers/product/operation?plan_id="+id, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+fresh.token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var receipt domain.Operation
	if err = json.NewDecoder(response.Body).Decode(&receipt); err != nil || response.StatusCode != http.StatusOK || receipt.ID != result["id"] || receipt.PlanID != id || receipt.PlanHash != hash {
		t.Fatalf("replacement restart receipt: %d %+v %v", response.StatusCode, receipt, err)
	}
}
