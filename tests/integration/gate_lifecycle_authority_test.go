package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/contextgraph"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/gardengate"
	"garden.local/architecture/internal/genesis"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/history"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
)

// This exercises actual People/Decision records and authenticated participants.
// Terminal non-effect here is restricted to the legacy whole-Ledger Plan fence;
// it does not claim attempt cancellation or general-purpose recovery.
func TestProductLifecycleUsesIndependentAuthority(t *testing.T) {
	_, pd := database(t)
	_, dd := database(t)
	_, td := database(t)
	_, wd := database(t)
	open := func(d string) *store.PostgresStore {
		t.Helper()
		s, e := store.NewPostgresStore(d)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	people, decisions, product, work := open(pd), open(dd), open(td), open(wd)
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	verifier := auth.Verifier{PublicKey: pub, Issuer: "issuer", Audience: "garden", Now: clock}
	makePrincipal := func(subject string, scopes []string) auth.Principal {
		return auth.Principal{Subject: subject, Participant: subject, Tenant: "tenant", Issuer: "issuer", Audience: "garden", Scopes: scopes, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	}
	sign := func(p auth.Principal, scope string) context.Context {
		t.Helper()
		token, e := auth.SignEd25519(p, priv)
		if e != nil {
			t.Fatal(e)
		}
		c, e := verifier.Authenticate(context.Background(), token, scope)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	owner := makePrincipal("person:owner", []string{"garden.genesis", "people.grant", "decision.approve"})
	ownerCtx := sign(owner, "garden.genesis")
	if _, e = genesis.Establish(ownerCtx, people, genesis.Spec{TenantID: "tenant", LedgerID: "people", OwnerID: owner.Participant, AuthorityUntil: now.Add(time.Hour)}, clock); e != nil {
		t.Fatal(e)
	}
	grant := func(id, subject, permission string) {
		t.Helper()
		_, e := governance.CreateGrant(ownerCtx, people, "tenant", governance.Grant{ID: id, Subject: subject, Permission: permission, TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(20 * time.Minute)}, clock)
		if e != nil {
			t.Fatal(e)
		}
	}
	grant("grant:manager", owner.Participant, "manage")
	grant("grant:approver", owner.Participant, "approve")
	actor := makePrincipal("software:actor", []string{"ledger.plan", "ledger.apply"})
	reader := makePrincipal("software:reader", []string{"ledger.read:product", "ledger.plan", "ledger.apply"})
	grant("grant:execute", actor.Participant, "execute")
	grant("grant:observe", reader.Participant, "observe")
	grant("grant:recovery-execute", reader.Participant, "execute")
	for _, p := range []auth.Principal{actor, reader} {
		c := governance.Credential{ID: "credential:" + p.Participant, Subject: p.Subject, Participant: p.Participant, Issuer: p.Issuer, Audience: p.Audience, AllowedScopes: p.Scopes, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
		if _, e = governance.ManageCredential(ownerCtx, people, "tenant", "grant:manager", "product", "issue", c, clock); e != nil {
			t.Fatal(e)
		}
	}
	actor.CredentialID = "credential:" + actor.Participant
	reader.CredentialID = "credential:" + reader.Participant
	actorCtx := sign(actor, "ledger.apply")
	readerCtx := sign(reader, "ledger.read:product")
	svc := kernel.NewService(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), nil)
	productMeta := func(purpose string) map[string]interface{} {
		return map[string]interface{}{"ledger_id": "product", "resource_type": "product", "schema_version": "1.0.0", "data": map[string]interface{}{"description": "Synthetic recovery fixture", "purpose": purpose}}
	}
	plan, e := svc.Plan(actorCtx, kernel.PlanRequest{ActorID: actor.Participant, Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "product:original", "title": "Original", "meta": productMeta("Original change")}}}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = governance.Approve(ownerCtx, people, decisions, "tenant", "grant:approver", "product", "approval:test", plan.ID, plan.Hash, actor.Participant, "grant:execute", now.Add(time.Minute), clock); e != nil {
		t.Fatal(e)
	}
	sources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: "product", Now: clock}
	pg := gardengate.ProductLifecyclePolicy{People: people, Product: product, Tenant: "tenant", Purpose: "development", Approval: gardengate.Gate{Approvals: sources, Authority: sources, Now: clock}, CheckCredential: func(c context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(c, people, p, "product", at)
	}}
	gate := gardengate.LifecycleGate{Tenant: "tenant", Now: clock, Policy: pg}
	effectGate := gardengate.PrincipalGate{Tenant: "tenant", Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: clock}, CheckCredential: pg.CheckCredential}
	effectService := kernel.NewServiceWithValidation(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), effectGate.Authorize, productledger.ValidateEffect)
	req := gardengate.LifecycleRequest{Actor: actor.Participant, Tenant: "tenant", Action: gardengate.Initiate, Target: "product", Purpose: "development", PlanID: plan.ID, PlanHash: plan.Hash, Authority: "approval:test"}
	d, e := gate.Evaluate(actorCtx, req)
	if e != nil || d.Outcome != gardengate.LifecycleAllow {
		t.Fatalf("execution: %+v %v", d, e)
	}
	req.Action = gardengate.Continue
	if d, e = gate.Evaluate(actorCtx, req); e != nil || d.Outcome != gardengate.LifecycleDeny {
		t.Fatalf("unimplemented continuation: %+v %v", d, e)
	}
	req.Actor = reader.Participant
	req.Action = gardengate.Inspect
	req.Authority = "grant:observe"
	d, e = gate.Evaluate(readerCtx, req)
	if e != nil || d.Outcome != gardengate.LifecycleAllow {
		t.Fatalf("inspection: %+v %v", d, e)
	}
	// Exercise the opt-in service interface with the independently signed
	// reader, while the policy reads actual People and Product histories.
	server := httptest.NewServer(api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: effectService, Store: product, Tenant: "tenant"}}, Lifecycle: &gate, PlanOutcome: true})
	defer server.Close()
	readerToken, e := auth.SignEd25519(reader, priv)
	if e != nil {
		t.Fatal(e)
	}
	postLifecycle := func(r gardengate.LifecycleRequest) int {
		t.Helper()
		body, e := json.Marshal(r)
		if e != nil {
			t.Fatal(e)
		}
		httpReq, e := http.NewRequest(http.MethodPost, server.URL+"/v1/ledgers/product/lifecycle", bytes.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		httpReq.Header.Set("Authorization", "Bearer "+readerToken)
		resp, e := http.DefaultClient.Do(httpReq)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if status := postLifecycle(req); status != http.StatusOK {
		t.Fatalf("HTTP inspection: %d", status)
	}
	req.AttemptID = "attempt:unverified"
	if d, e = gate.Evaluate(readerCtx, req); e != nil || d.Outcome != gardengate.LifecycleDeny {
		t.Fatalf("unverified attempt accepted: %+v %v", d, e)
	}
	req.AttemptID = ""
	// A second participant inspects an unresolved Plan, then executes a
	// separately approved, useful Product change at the same basis. The
	// existing Kernel's writer lock and stale check fence the earlier Plan;
	// this is Plan-level non-effect, not an attempt cancellation.
	post := func(path string, body interface{}, token string) (int, map[string]interface{}) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		httpReq, err := http.NewRequest(http.MethodPost, server.URL+"/v1/ledgers/product/"+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		httpReq.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(httpReq)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var value map[string]interface{}
		_ = json.NewDecoder(resp.Body).Decode(&value)
		return resp.StatusCode, value
	}
	req.Action = gardengate.Reconcile
	if status, value := post("plan-outcome", req, readerToken); status != 200 || value["state"] != "unknown" {
		t.Fatalf("unresolved outcome: %d %v", status, value)
	}
	wrongHash := req
	wrongHash.PlanHash = "sha256:wrong"
	if status, value := post("plan-outcome", wrongHash, readerToken); status != http.StatusForbidden {
		t.Fatalf("wrong plan hash accepted: %d %v", status, value)
	}
	disabledServer := httptest.NewServer(api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: effectService, Store: product, Tenant: "tenant"}}, Lifecycle: &gate})
	disabledBody, _ := json.Marshal(req)
	disabledReq, err := http.NewRequest(http.MethodPost, disabledServer.URL+"/v1/ledgers/product/plan-outcome", bytes.NewReader(disabledBody))
	if err != nil {
		t.Fatal(err)
	}
	disabledReq.Header.Set("Authorization", "Bearer "+readerToken)
	disabledResponse, err := http.DefaultClient.Do(disabledReq)
	if err != nil {
		t.Fatal(err)
	}
	disabledResponse.Body.Close()
	disabledServer.Close()
	if disabledResponse.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("disabled proof endpoint: %d", disabledResponse.StatusCode)
	}
	// A local Runtime was interrupted before dispatch. Its provisional bytes
	// remain local; the independently authenticated reader does not need them
	// to ask the Ledger for the Plan outcome.
	runtimeDir := identityClientTempDir(t)
	if e = os.Chmod(runtimeDir, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat("../../components/registry/dist/domains/product/cli.js"); e != nil {
		t.Fatal("build the registry client before this integration test")
	}
	stageScript := `import { LocalPlanStaging } from './dist/core/runtime-store/local-plan-staging.js';
const [directory,base,id,hash]=process.argv.slice(1);
const partition=JSON.stringify(['tenant','product','runtime:original',base,undefined,undefined,'legacy',undefined,undefined]);
const store=new LocalPlanStaging(directory,partition);
const stage=await store.appendEvent({type:'approved-plan',ledgerId:'product',idempotencyKey:id,payload:{plan_id:id,plan_hash:hash},status:'provisional'});
if(!await store.beginAttempt(stage.id)) throw new Error('attempt not staged');`
	stage := exec.Command("node", "--input-type=module", "-e", stageScript, runtimeDir, server.URL, plan.ID, plan.Hash)
	stage.Dir = "../../components/registry"
	if out, err := stage.CombinedOutput(); err != nil {
		t.Fatalf("stage Runtime: %v %s", err, out)
	}
	barrierStatus, barrierValue := post("plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "product:recovery", "title": "Recovery", "meta": productMeta("Record recovery progress")}}}}, readerToken)
	if barrierStatus != 200 {
		t.Fatalf("recovery plan: %d %v", barrierStatus, barrierValue)
	}
	barrierID, idOK := barrierValue["id"].(string)
	barrierHash, hashOK := barrierValue["hash"].(string)
	if !idOK || !hashOK {
		t.Fatal("recovery plan identity missing")
	}
	if _, e = governance.Approve(ownerCtx, people, decisions, "tenant", "grant:approver", "product", "approval:recovery", barrierID, barrierHash, reader.Participant, "grant:recovery-execute", now.Add(time.Minute), clock); e != nil {
		t.Fatal(e)
	}
	recoveryDecision := req
	recoveryDecision.Action, recoveryDecision.PlanID, recoveryDecision.PlanHash, recoveryDecision.Authority = gardengate.Recover, barrierID, barrierHash, "approval:recovery"
	if decision, err := gate.Evaluate(readerCtx, recoveryDecision); err != nil || decision.Outcome != gardengate.LifecycleAllow {
		t.Fatalf("authorized recovery plan: %+v %v", decision, err)
	}
	if status, value := post("apply", map[string]string{"plan_id": barrierID, "plan_hash": barrierHash, "approval_id": "approval:recovery"}, readerToken); status != 200 {
		t.Fatalf("recovery effect: %d %v", status, value)
	} else {
		authorization, ok := value["authorization"].(map[string]interface{})
		if !ok || authorization["reference"] != "approval:recovery" || authorization["kind"] != "approval" || value["actor_id"] != reader.Participant {
			t.Fatalf("recovery authority provenance missing: %v", value)
		}
	}
	if status, value := post("plan-outcome", req, readerToken); status != 200 || value["state"] != "stale-non-effect" {
		t.Fatalf("fenced outcome: %d %v", status, value)
	} else if _, ok := value["gate_decision"].(map[string]interface{}); !ok {
		t.Fatalf("reconciliation authority observation missing: %v", value)
	}
	reconcile := exec.Command("node", "../../components/registry/dist/domains/product/cli.js", "runtime-reconcile-outcome", plan.ID, plan.Hash, reader.Participant, "grant:observe", "development")
	reconcile.Env = append(os.Environ(), "GARDEN_PRODUCT_API="+server.URL, "GARDEN_TENANT=tenant", "GARDEN_PARTICIPANT_TOKEN="+readerToken, "GARDEN_PARTICIPANT_STATE_DIR="+runtimeDir, "GARDEN_PARTICIPANT_CACHE_ID=runtime:original")
	out, err := reconcile.CombinedOutput()
	if err != nil {
		t.Fatalf("Runtime reconcile: %v %s", err, out)
	}
	var reconciled map[string]interface{}
	if json.Unmarshal(out, &reconciled) != nil || reconciled["state"] != "terminal-non-effect" {
		t.Fatalf("Runtime outcome: %s", out)
	}
	committed := req
	committed.PlanID, committed.PlanHash = barrierID, barrierHash
	if status, value := post("plan-outcome", committed, readerToken); status != 200 || value["state"] != "committed" {
		t.Fatalf("committed outcome: %d %v", status, value)
	}
	actorToken, e := auth.SignEd25519(actor, priv)
	if e != nil {
		t.Fatal(e)
	}
	if status, value := post("apply", map[string]string{"plan_id": plan.ID, "plan_hash": plan.Hash, "approval_id": "approval:test"}, actorToken); status == 200 {
		t.Fatalf("delayed original applied: %v", value)
	}
	// A distinct Plan commits through the real Gate but loses its HTTP response.
	// The independent reader can still recover its authoritative receipt.
	status, lossPlan := post("plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "product:committed", "title": "Committed", "meta": productMeta("Verify committed recovery")}}}}, actorToken)
	if status != 200 {
		t.Fatalf("committed plan: %d %v", status, lossPlan)
	}
	lossID, idOK := lossPlan["id"].(string)
	lossHash, hashOK := lossPlan["hash"].(string)
	if !idOK || !hashOK {
		t.Fatal("committed plan identity missing")
	}
	if _, e = governance.Approve(ownerCtx, people, decisions, "tenant", "grant:approver", "product", "approval:lost-response", lossID, lossHash, actor.Participant, "grant:execute", now.Add(time.Minute), clock); e != nil {
		t.Fatal(e)
	}
	stage = exec.Command("node", "--input-type=module", "-e", stageScript, runtimeDir, server.URL, lossID, lossHash)
	stage.Dir = "../../components/registry"
	if out, err := stage.CombinedOutput(); err != nil {
		t.Fatalf("stage committed Runtime: %v %s", err, out)
	}
	lossHandler := api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: effectService, Store: product, Tenant: "tenant"}}, Lifecycle: &gate, PlanOutcome: true}
	lossServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder := httptest.NewRecorder()
		lossHandler.ServeHTTP(recorder, r)
		if recorder.Code == http.StatusOK {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		w.WriteHeader(recorder.Code)
		_, _ = w.Write(recorder.Body.Bytes())
	}))
	lossPayload, _ := json.Marshal(map[string]string{"plan_id": lossID, "plan_hash": lossHash, "approval_id": "approval:lost-response"})
	lossReq, e := http.NewRequest(http.MethodPost, lossServer.URL+"/v1/ledgers/product/apply", bytes.NewReader(lossPayload))
	if e != nil {
		t.Fatal(e)
	}
	lossReq.Header.Set("Authorization", "Bearer "+actorToken)
	if resp, err := http.DefaultClient.Do(lossReq); err == nil {
		resp.Body.Close()
		t.Fatal("expected lost response")
	}
	lossServer.Close()
	lostOutcome := req
	lostOutcome.PlanID, lostOutcome.PlanHash = lossID, lossHash
	if status, value := post("plan-outcome", lostOutcome, readerToken); status != 200 || value["state"] != "committed" {
		t.Fatalf("lost response outcome: %d %v", status, value)
	}
	reconcile = exec.Command("node", "../../components/registry/dist/domains/product/cli.js", "runtime-reconcile-outcome", lossID, lossHash, reader.Participant, "grant:observe", "development")
	reconcile.Env = append(os.Environ(), "GARDEN_PRODUCT_API="+server.URL, "GARDEN_TENANT=tenant", "GARDEN_PARTICIPANT_TOKEN="+readerToken, "GARDEN_PARTICIPANT_STATE_DIR="+runtimeDir, "GARDEN_PARTICIPANT_CACHE_ID=runtime:original")
	out, err = reconcile.CombinedOutput()
	if err != nil {
		t.Fatalf("committed Runtime reconcile: %v %s", err, out)
	}
	if json.Unmarshal(out, &reconciled) != nil || reconciled["state"] != "confirmed" {
		t.Fatalf("committed Runtime outcome: %s", out)
	}
	// Compete an in-flight, already authorized Apply against a separately
	// approved recovery effect. The first holds the real writer lock. Recovery
	// must wait and then fail stale if the original commits.
	raceStatus, racePlan := post("plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "product:race-original", "title": "Race original", "meta": productMeta("Verify in-flight execution")}}}}, actorToken)
	if raceStatus != 200 {
		t.Fatalf("race plan: %d %v", raceStatus, racePlan)
	}
	raceID, idOK := racePlan["id"].(string)
	raceHash, hashOK := racePlan["hash"].(string)
	if !idOK || !hashOK {
		t.Fatal("race identity missing")
	}
	recoveryStatus, recoveryPlan := post("plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "product:race-recovery", "title": "Race recovery", "meta": productMeta("Verify competing recovery")}}}}, readerToken)
	if recoveryStatus != 200 {
		t.Fatalf("race recovery plan: %d %v", recoveryStatus, recoveryPlan)
	}
	recoveryID, idOK := recoveryPlan["id"].(string)
	recoveryHash, hashOK := recoveryPlan["hash"].(string)
	if !idOK || !hashOK {
		t.Fatal("race recovery identity missing")
	}
	if _, e = governance.Approve(ownerCtx, people, decisions, "tenant", "grant:approver", "product", "approval:race", raceID, raceHash, actor.Participant, "grant:execute", now.Add(time.Minute), clock); e != nil {
		t.Fatal(e)
	}
	if _, e = governance.Approve(ownerCtx, people, decisions, "tenant", "grant:approver", "product", "approval:race-recovery", recoveryID, recoveryHash, reader.Participant, "grant:recovery-execute", now.Add(time.Minute), clock); e != nil {
		t.Fatal(e)
	}
	entered, release, arrived := make(chan struct{}), make(chan struct{}), make(chan struct{})
	racingService := kernel.NewServiceWithValidation(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(c context.Context, r kernel.ApplyRequest, p domain.Plan) error {
		if err := effectGate.Authorize(c, r, p); err != nil {
			return err
		}
		if r.PlanID == raceID {
			close(entered)
			select {
			case <-release:
			case <-c.Done():
				return c.Err()
			}
		}
		return nil
	}, productledger.ValidateEffect)
	raceHandler := api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: racingService, Store: product, Tenant: "tenant"}}, Lifecycle: &gate, PlanOutcome: true}
	raceServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Fixture-Recovery") == "1" {
			close(arrived)
		}
		raceHandler.ServeHTTP(w, r)
	}))
	defer raceServer.Close()
	raceApply := func(id, hash, approval, token string, recovery bool, done chan<- int) {
		body, _ := json.Marshal(map[string]string{"plan_id": id, "plan_hash": hash, "approval_id": approval})
		r, err := http.NewRequest(http.MethodPost, raceServer.URL+"/v1/ledgers/product/apply", bytes.NewReader(body))
		if err != nil {
			done <- 0
			return
		}
		r.Header.Set("Authorization", "Bearer "+token)
		if recovery {
			r.Header.Set("X-Fixture-Recovery", "1")
		}
		response, err := http.DefaultClient.Do(r)
		if err != nil {
			done <- 0
			return
		}
		defer response.Body.Close()
		done <- response.StatusCode
	}
	originalDone, recoveryDone := make(chan int, 1), make(chan int, 1)
	go raceApply(raceID, raceHash, "approval:race", actorToken, false, originalDone)
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("original did not reach controlled point")
	}
	go raceApply(recoveryID, recoveryHash, "approval:race-recovery", readerToken, true, recoveryDone)
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("recovery did not reach service")
	}
	outcomeArrived := make(chan struct{})
	outcomeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(outcomeArrived); raceHandler.ServeHTTP(w, r) }))
	defer outcomeServer.Close()
	raceQuery := req
	raceQuery.PlanID, raceQuery.PlanHash = raceID, raceHash
	raceQueryBody, _ := json.Marshal(raceQuery)
	queryDone := make(chan map[string]interface{}, 1)
	go func() {
		r, err := http.NewRequest(http.MethodPost, outcomeServer.URL+"/v1/ledgers/product/plan-outcome", bytes.NewReader(raceQueryBody))
		if err != nil {
			queryDone <- nil
			return
		}
		r.Header.Set("Authorization", "Bearer "+readerToken)
		response, err := http.DefaultClient.Do(r)
		if err != nil {
			queryDone <- nil
			return
		}
		defer response.Body.Close()
		var result map[string]interface{}
		if response.StatusCode != 200 || json.NewDecoder(response.Body).Decode(&result) != nil {
			queryDone <- nil
			return
		}
		queryDone <- result
	}()
	select {
	case <-outcomeArrived:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("outcome query did not reach service")
	}
	select {
	case early := <-queryDone:
		close(release)
		t.Fatalf("outcome returned while Apply held writer lock: %v", early)
	default:
	}
	close(release)
	if a, b := <-originalDone, <-recoveryDone; a != 200 || b == 200 || b == 0 {
		t.Fatalf("race statuses original=%d recovery=%d", a, b)
	}
	if value := <-queryDone; value == nil || value["state"] != "committed" {
		t.Fatalf("concurrent outcome: %v", value)
	}
	raceOutcome := req
	raceOutcome.PlanID, raceOutcome.PlanHash = raceID, raceHash
	if status, value := post("plan-outcome", raceOutcome, readerToken); status != 200 || value["state"] != "committed" {
		t.Fatalf("race original outcome: %d %v", status, value)
	}
	// Interrupt an admitted Apply after Gate authorization but before commit.
	// A separately approved recovery effect waits for rollback under the same
	// writer lock and then makes that exact legacy Plan stale.
	abortStatus, abortPlan := post("plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "product:interrupted", "title": "Interrupted", "meta": productMeta("Exercise pre-commit interruption")}}}}, actorToken)
	if abortStatus != 200 {
		t.Fatalf("interrupted plan: %d %v", abortStatus, abortPlan)
	}
	abortID, idOK := abortPlan["id"].(string)
	abortHash, hashOK := abortPlan["hash"].(string)
	if !idOK || !hashOK {
		t.Fatal("interrupted identity missing")
	}
	stopStatus, stopPlan := post("plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "product:interrupt-recovery", "title": "Interrupt recovery", "meta": productMeta("Record interrupted recovery")}}}}, readerToken)
	if stopStatus != 200 {
		t.Fatalf("interrupt recovery plan: %d %v", stopStatus, stopPlan)
	}
	stopID, idOK := stopPlan["id"].(string)
	stopHash, hashOK := stopPlan["hash"].(string)
	if !idOK || !hashOK {
		t.Fatal("interrupt recovery identity missing")
	}
	if _, e = governance.Approve(ownerCtx, people, decisions, "tenant", "grant:approver", "product", "approval:interrupt", abortID, abortHash, actor.Participant, "grant:execute", now.Add(time.Minute), clock); e != nil {
		t.Fatal(e)
	}
	if _, e = governance.Approve(ownerCtx, people, decisions, "tenant", "grant:approver", "product", "approval:interrupt-recovery", stopID, stopHash, reader.Participant, "grant:recovery-execute", now.Add(time.Minute), clock); e != nil {
		t.Fatal(e)
	}
	abortEntered := make(chan struct{})
	abortService := kernel.NewServiceWithValidation(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(c context.Context, r kernel.ApplyRequest, p domain.Plan) error {
		if err := effectGate.Authorize(c, r, p); err != nil {
			return err
		}
		if r.PlanID == abortID {
			close(abortEntered)
			<-c.Done()
			return c.Err()
		}
		return nil
	}, productledger.ValidateEffect)
	abortServer := httptest.NewServer(api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: abortService, Store: product, Tenant: "tenant"}}})
	defer abortServer.Close()
	abortCtx, abortRequest := context.WithCancel(context.Background())
	abortBody, _ := json.Marshal(map[string]string{"plan_id": abortID, "plan_hash": abortHash, "approval_id": "approval:interrupt"})
	abortHTTP, e := http.NewRequestWithContext(abortCtx, http.MethodPost, abortServer.URL+"/v1/ledgers/product/apply", bytes.NewReader(abortBody))
	if e != nil {
		t.Fatal(e)
	}
	abortHTTP.Header.Set("Authorization", "Bearer "+actorToken)
	abortDone := make(chan error, 1)
	go func() {
		response, err := http.DefaultClient.Do(abortHTTP)
		if err == nil {
			response.Body.Close()
		}
		abortDone <- err
	}()
	select {
	case <-abortEntered:
	case <-time.After(10 * time.Second):
		abortRequest()
		t.Fatal("interrupted Apply did not reach effect boundary")
	}
	abortRequest()
	if err := <-abortDone; err == nil {
		t.Fatal("interrupted client unexpectedly received success")
	}
	if status, value := post("apply", map[string]string{"plan_id": stopID, "plan_hash": stopHash, "approval_id": "approval:interrupt-recovery"}, readerToken); status != 200 {
		t.Fatalf("interrupt recovery effect: %d %v", status, value)
	}
	abortedOutcome := req
	abortedOutcome.PlanID, abortedOutcome.PlanHash = abortID, abortHash
	if status, value := post("plan-outcome", abortedOutcome, readerToken); status != 200 || value["state"] != "stale-non-effect" {
		t.Fatalf("interrupted outcome: %d %v", status, value)
	}
	if status, value := post("apply", map[string]string{"plan_id": abortID, "plan_hash": abortHash, "approval_id": "approval:interrupt"}, actorToken); status == 200 {
		t.Fatalf("interrupted Plan later applied: %v", value)
	}
	runtimeBase := server.URL
	server.Close()
	restartedService := kernel.NewServiceWithValidation(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), effectGate.Authorize, productledger.ValidateEffect)
	server = httptest.NewServer(api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: restartedService, Store: product, Tenant: "tenant"}}, Lifecycle: &gate, PlanOutcome: true})
	defer server.Close()
	if status, value := post("plan-outcome", req, readerToken); status != 200 || value["state"] != "stale-non-effect" {
		t.Fatalf("restarted outcome: %d %v", status, value)
	}
	if status, value := post("plan-outcome", committed, readerToken); status != 200 || value["state"] != "committed" {
		t.Fatalf("restarted receipt: %d %v", status, value)
	}
	if status, value := post("plan-outcome", lostOutcome, readerToken); status != 200 || value["state"] != "committed" {
		t.Fatalf("restarted lost-response receipt: %d %v", status, value)
	}
	// Start a separate executable against the same disposable Ledger schemas,
	// then restart it and independently read both outcomes over HTTP.
	fixtureBin := filepath.Join(runtimeDir, "gate-fixture")
	buildFixture := exec.Command("go", "build", "-o", fixtureBin, "./tests/integration/testdata/gate_fixture")
	buildFixture.Dir = "../.."
	if out, err := buildFixture.CombinedOutput(); err != nil {
		t.Fatalf("build service fixture: %v %s", err, out)
	}
	for i := 0; i < 2; i++ {
		fixture := exec.Command(fixtureBin)
		fixture.Env = append(os.Environ(), "FIXTURE_PEOPLE_DSN="+pd, "FIXTURE_DECISION_DSN="+dd, "FIXTURE_PRODUCT_DSN="+td, "FIXTURE_PUBLIC_KEY="+base64.StdEncoding.EncodeToString(pub))
		stdout, err := fixture.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		fixture.Stderr = &stderr
		if err := fixture.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = fixture.Process.Kill(); _ = fixture.Wait() })
		address, err := bufio.NewReader(stdout).ReadString('\n')
		if err != nil {
			_ = fixture.Process.Kill()
			_ = fixture.Wait()
			t.Fatalf("fixture startup: %v %s", err, stderr.String())
		}
		for _, item := range []struct {
			request gardengate.LifecycleRequest
			state   string
		}{{req, "stale-non-effect"}, {lostOutcome, "committed"}} {
			body, err := json.Marshal(item.request)
			if err != nil {
				t.Fatal(err)
			}
			httpReq, err := http.NewRequest(http.MethodPost, "http://"+strings.TrimSpace(address)+"/v1/ledgers/product/plan-outcome", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			httpReq.Header.Set("Authorization", "Bearer "+readerToken)
			response, err := http.DefaultClient.Do(httpReq)
			if err != nil {
				_ = fixture.Process.Kill()
				_ = fixture.Wait()
				t.Fatal(err)
			}
			var value map[string]interface{}
			err = json.NewDecoder(response.Body).Decode(&value)
			response.Body.Close()
			if err != nil || response.StatusCode != 200 || value["state"] != item.state {
				_ = fixture.Process.Kill()
				_ = fixture.Wait()
				t.Fatalf("separate service outcome: %d %v %v", response.StatusCode, value, err)
			}
		}
		if err := fixture.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = fixture.Wait()
	}
	if os.Getenv("GARDEN_LIFECYCLE_MEASURE") == "1" {
		// Optional illustrative latency measurement, not a throughput or scale test.
		samples := make([]time.Duration, 50)
		for i := range samples {
			started := time.Now()
			status, value := post("plan-outcome", lostOutcome, readerToken)
			samples[i] = time.Since(started)
			if status != 200 || value["state"] != "committed" {
				t.Fatalf("measurement outcome: %d %v", status, value)
			}
		}
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		t.Logf("illustrative sequential loopback outcome latency n=50 p50=%s p95=%s p99=%s", samples[24], samples[47], samples[49])
	}
	// Exercise a separately composed incremental history service with two
	// independently authenticated readers and actual People grant checks.
	second := makePrincipal("software:second-reader", []string{"ledger.read:product"})
	grant("grant:second-observe", second.Participant, "observe")
	credential := governance.Credential{ID: "credential:" + second.Participant, Subject: second.Subject, Participant: second.Participant, Issuer: second.Issuer, Audience: second.Audience, AllowedScopes: second.Scopes, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	if _, err := governance.ManageCredential(ownerCtx, people, "tenant", "grant:manager", "product", "issue", credential, clock); err != nil {
		t.Fatal(err)
	}
	second.CredentialID = credential.ID
	secondToken, err := auth.SignEd25519(second, priv)
	if err != nil {
		t.Fatal(err)
	}
	historyService := &history.Service{Tenant: "tenant", Ledger: "product", Store: product, Authorize: func(ctx context.Context, p auth.Principal, authority, purpose string) (bool, error) {
		if purpose != "development" {
			return false, nil
		}
		if err := governance.CheckCredential(ctx, people, p, "product", now); err != nil {
			return false, err
		}
		position, err := people.ResolveAsOf(ctx, domain.AsOf{})
		if err != nil {
			return false, err
		}
		return governance.CheckGrantAt(ctx, people, authority, p.Participant, "observe", "product", position, now)
	}}
	historyServer := httptest.NewServer(api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: effectService, Store: product, Tenant: "tenant"}}, IncrementalHistory: historyService})
	defer historyServer.Close()
	readHistory := func(token string, request history.Request) (int, history.Response) {
		t.Helper()
		data, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		q, err := http.NewRequest(http.MethodPost, historyServer.URL+"/v1/ledgers/product/node-history", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		q.Header.Set("Authorization", "Bearer "+token)
		response, err := http.DefaultClient.Do(q)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var value history.Response
		_ = json.NewDecoder(response.Body).Decode(&value)
		return response.StatusCode, value
	}
	firstRequest := history.Request{Node: "product:recovery", Authority: "grant:observe", Purpose: "development", Limit: 1}
	secondRequest := history.Request{Node: "product:recovery", Authority: "grant:second-observe", Purpose: "development", Limit: 1}
	status1, firstSnapshot := readHistory(readerToken, firstRequest)
	status2, secondSnapshot := readHistory(secondToken, secondRequest)
	if status1 != 200 || status2 != 200 || firstSnapshot.Node == nil || secondSnapshot.Node == nil || firstSnapshot.Cursor != secondSnapshot.Cursor {
		t.Fatalf("independent snapshots: %d %d %+v %+v", status1, status2, firstSnapshot, secondSnapshot)
	}
	// A separate Python standard-library client implements the same JSON HTTP
	// contract independently of the TypeScript Runtime adapter.
	pythonClient := `import json, os, urllib.request
payload = {"node":"product:recovery", "authority":"grant:observe", "purpose":"development"}
req = urllib.request.Request(os.environ["FIXTURE_URL"] + "/v1/ledgers/product/node-history", data=json.dumps(payload).encode(), headers={"Authorization":"Bearer " + os.environ["FIXTURE_TOKEN"], "Content-Type":"application/json"})
with urllib.request.urlopen(req, timeout=5) as response:
 data=json.load(response)
 assert data["version"]=="1" and data["complete"] and data["node"]["node_id"]=="product:recovery" and data["cursor"]["ledger"]=="product"
`
	python := exec.Command("python3", "-c", pythonClient)
	python.Env = append(os.Environ(), "FIXTURE_URL="+historyServer.URL, "FIXTURE_TOKEN="+readerToken)
	if out, err := python.CombinedOutput(); err != nil {
		t.Fatalf("independent Python history client: %v %s", err, out)
	}
	firstRuntimeDir, secondRuntimeDir := identityClientTempDir(t), identityClientTempDir(t)
	runtimeSyncScript := `import { LocalNodeSync } from './dist/core/runtime-store/node-sync.js';
const [dir, base, grant] = process.argv.slice(1);
const runtime = new LocalNodeSync(dir, {tenant:'tenant', ledger:'product', node:'product:recovery', authority:grant, purpose:'development'}, async body => {
  if (process.env.FIXTURE_OFFLINE === '1') return {ok:false,error:{code:'unavailable',message:'offline',retryable:true}};
  try { const r = await fetch(base+'/v1/ledgers/product/node-history', {method:'POST', headers:{authorization:'Bearer '+process.env.FIXTURE_TOKEN, 'content-type':'application/json'}, body:JSON.stringify(body)});
    return r.ok ? {ok:true, value:await r.json()} : {ok:false, error:{code:r.status===403?'restricted':'unavailable',message:'unavailable',retryable:false}};
  } catch { return {ok:false,error:{code:'unavailable',message:'unavailable',retryable:true}}; }
});
console.log(JSON.stringify(await runtime.sync()));`
	runRuntime := func(directory, token, grant string, offline ...bool) map[string]interface{} {
		t.Helper()
		cmd := exec.Command("node", "--input-type=module", "-e", runtimeSyncScript, directory, historyServer.URL, grant)
		cmd.Dir = "../../components/registry"
		cmd.Env = append(os.Environ(), "FIXTURE_TOKEN="+token)
		if len(offline) > 0 && offline[0] {
			cmd.Env = append(cmd.Env, "FIXTURE_OFFLINE=1")
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("independent Runtime sync: %v %s", err, out)
		}
		var result map[string]interface{}
		if err := json.Unmarshal(out, &result); err != nil {
			t.Fatalf("Runtime response: %v %s", err, out)
		}
		return result
	}
	for _, result := range []map[string]interface{}{runRuntime(firstRuntimeDir, readerToken, "grant:observe"), runRuntime(secondRuntimeDir, secondToken, "grant:second-observe")} {
		if result["state"] != "fresh" {
			t.Fatalf("initial Runtime sync: %v", result)
		}
	}
	if result := runRuntime(secondRuntimeDir, secondToken, "grant:second-observe", true); result["state"] != "stale" {
		t.Fatalf("offline Runtime context: %v", result)
	}
	deniedRequest := secondRequest
	deniedRequest.Authority = "grant:observe"
	if status, _ := readHistory(secondToken, deniedRequest); status != http.StatusForbidden {
		t.Fatalf("other participant's grant accepted: %d", status)
	}
	unrelatedStatus, unrelatedPlan := post("plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "product:unrelated-history", "title": "Unrelated", "meta": productMeta("Check selective paging")}}}}, readerToken)
	if unrelatedStatus != 200 {
		t.Fatalf("unrelated history plan: %d %v", unrelatedStatus, unrelatedPlan)
	}
	unrelatedID, unrelatedHash := unrelatedPlan["id"].(string), unrelatedPlan["hash"].(string)
	if _, err := governance.Approve(ownerCtx, people, decisions, "tenant", "grant:approver", "product", "approval:unrelated-history", unrelatedID, unrelatedHash, reader.Participant, "grant:recovery-execute", now.Add(time.Minute), clock); err != nil {
		t.Fatal(err)
	}
	if status, value := post("apply", map[string]string{"plan_id": unrelatedID, "plan_hash": unrelatedHash, "approval_id": "approval:unrelated-history"}, readerToken); status != 200 {
		t.Fatalf("unrelated history apply: %d %v", status, value)
	}
	changeStatus, changePlan := post("plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "product:recovery", "title": "Recovery updated", "meta": productMeta("Record recovery progress")}}}}, readerToken)
	if changeStatus != 200 {
		t.Fatalf("history amendment plan: %d %v", changeStatus, changePlan)
	}
	changeID, changeHash := changePlan["id"].(string), changePlan["hash"].(string)
	if _, err := governance.Approve(ownerCtx, people, decisions, "tenant", "grant:approver", "product", "approval:history", changeID, changeHash, reader.Participant, "grant:recovery-execute", now.Add(time.Minute), clock); err != nil {
		t.Fatal(err)
	}
	if status, value := post("apply", map[string]string{"plan_id": changeID, "plan_hash": changeHash, "approval_id": "approval:history"}, readerToken); status != 200 {
		t.Fatalf("history amendment: %d %v", status, value)
	}
	firstRequest.Cursor, secondRequest.Cursor = &firstSnapshot.Cursor, &secondSnapshot.Cursor
	status1, firstGap := readHistory(readerToken, firstRequest)
	status2, secondGap := readHistory(secondToken, secondRequest)
	if status1 != 200 || status2 != 200 || len(firstGap.Events) != 0 || len(secondGap.Events) != 0 || firstGap.Complete || secondGap.Complete {
		t.Fatalf("selective bounded page: %+v %+v", firstGap, secondGap)
	}
	firstRequest.Cursor, secondRequest.Cursor = &firstGap.Cursor, &secondGap.Cursor
	status1, firstPage := readHistory(readerToken, firstRequest)
	status2, secondPage := readHistory(secondToken, secondRequest)
	if status1 != 200 || status2 != 200 || len(firstPage.Events) != 1 || len(secondPage.Events) != 1 || firstPage.Events[0].OperationID != secondPage.Events[0].OperationID || !firstPage.Complete || !secondPage.Complete {
		t.Fatalf("independent catch-up: %d %d %+v %+v", status1, status2, firstPage, secondPage)
	}
	for _, result := range []map[string]interface{}{runRuntime(firstRuntimeDir, readerToken, "grant:observe"), runRuntime(secondRuntimeDir, secondToken, "grant:second-observe")} {
		n, ok := result["node"].(map[string]interface{})
		if !ok || n["title"] != "Recovery updated" || result["state"] != "fresh" {
			t.Fatalf("Runtime catch-up: %v", result)
		}
	}
	if status, replay := readHistory(secondToken, secondRequest); status != 200 || len(replay.Events) != 1 || replay.Events[0].OperationID != secondPage.Events[0].OperationID {
		t.Fatal("history replay identity changed")
	}
	badCursor := firstSnapshot.Cursor
	badCursor.Anchor = "wrong"
	firstRequest.Cursor = &badCursor
	if status, _ := readHistory(readerToken, firstRequest); status != http.StatusConflict {
		t.Fatalf("divergent cursor accepted: %d", status)
	}
	if _, err := governance.RevokeGrant(ownerCtx, people, "tenant", "grant:second-observe", clock); err != nil {
		t.Fatal(err)
	}
	secondRequest.Cursor = &secondPage.Cursor
	if status, _ := readHistory(secondToken, secondRequest); status != http.StatusForbidden {
		t.Fatalf("revoked history access: %d", status)
	}
	if result := runRuntime(secondRuntimeDir, secondToken, "grant:second-observe"); result["state"] != "restricted" || result["node"] != nil {
		t.Fatalf("restricted Runtime disclosure: %v", result)
	}
	// Project real authoritative Product operations; a single approved effect
	// creates a goal, its relationship and its Material atomically.
	applyGraph := func(approval string, intents ...domain.Intent) {
		t.Helper()
		status, planned := post("plan", map[string]interface{}{"intents": intents}, readerToken)
		if status != 200 {
			t.Fatalf("graph plan: %d %v", status, planned)
		}
		id, hash := planned["id"].(string), planned["hash"].(string)
		if _, err := governance.Approve(ownerCtx, people, decisions, "tenant", "grant:approver", "product", approval, id, hash, reader.Participant, "grant:recovery-execute", now.Add(time.Minute), clock); err != nil {
			t.Fatal(err)
		}
		if status, value := post("apply", map[string]string{"plan_id": id, "plan_hash": hash, "approval_id": approval}, readerToken); status != 200 {
			t.Fatalf("graph apply: %d %v", status, value)
		}
	}
	applyGraph("approval:graph-create",
		domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "goal:graph", "title": "Goal", "meta": map[string]interface{}{"ledger_id": "product", "resource_type": "goal", "schema_version": "1.0.0", "data": map[string]interface{}{"outcome": "A useful goal"}}}},
		domain.Intent{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:graph", "from_node_id": "product:recovery", "to_node_id": "goal:graph", "type": "contains"}},
		domain.Intent{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "material:graph", "node_id": "goal:graph", "content_ref": "https://example.invalid/evidence", "meta": map[string]interface{}{"title": "Evidence"}}},
	)
	grant("grant:graph-second", second.Participant, "observe")
	newContextService := func() *history.ContextService {
		return &history.ContextService{Tenant: "tenant", Ledger: "product", Store: product, Authorize: func(ctx context.Context, p auth.Principal, authority, purpose, root, relationship string) (bool, error) {
			if relationship != "contains" || (root != "product:recovery" && root != "goal:graph") {
				return false, nil
			}
			return historyService.Authorize(ctx, p, authority, purpose)
		}}
	}
	contextServer := httptest.NewServer(api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: effectService, Store: product, Tenant: "tenant"}}, ContextHistory: newContextService()})
	defer contextServer.Close()
	contextScript := `import {LocalContextSync} from './dist/core/runtime-store/context-sync.js';
const [dir,base,grant,root,mode]=process.argv.slice(1);
const sync=new LocalContextSync(dir,{tenant:'tenant',ledger:'product',root,relationship:'contains',authority:grant,purpose:'development'},async body=>{
 if(mode==='offline') return {ok:false,error:{code:'unavailable',message:'offline',retryable:true}};
 try {const r=await fetch(base+'/v1/ledgers/product/context-history',{method:'POST',headers:{authorization:'Bearer '+process.env.FIXTURE_TOKEN,'content-type':'application/json'},body:JSON.stringify(body)});return r.ok?{ok:true,value:await r.json()}:{ok:false,error:{code:r.status===403?'restricted':r.status===409?'conflict':'unavailable',message:'unavailable',retryable:false}};}
 catch{return {ok:false,error:{code:'unavailable',message:'offline',retryable:true}};}
});
if(mode==='release'){await sync.release();console.log(JSON.stringify((await sync.read())??null));}else{console.log(JSON.stringify(await sync.sync(mode==='reestablish')));}`
	contextA, contextB := identityClientTempDir(t), identityClientTempDir(t)
	runContext := func(dir, token, grant, root, mode string) map[string]interface{} {
		t.Helper()
		cmd := exec.Command("node", "--input-type=module", "-e", contextScript, dir, contextServer.URL, grant, root, mode)
		cmd.Dir = "../../components/registry"
		cmd.Env = append(os.Environ(), "FIXTURE_TOKEN="+token)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("context Runtime: %v %s", err, out)
		}
		var result map[string]interface{}
		if err = json.Unmarshal(out, &result); err != nil {
			t.Fatalf("context Runtime JSON: %v %s", err, out)
		}
		return result
	}
	contextCount := func(value map[string]interface{}, name string) int {
		t.Helper()
		g, ok := value["graph"].(map[string]interface{})
		if !ok {
			t.Fatalf("context missing graph: %v", value)
		}
		items, ok := g[name].([]interface{})
		if !ok {
			t.Fatalf("context missing %s: %v", name, value)
		}
		return len(items)
	}
	initialA := runContext(contextA, readerToken, "grant:observe", "product:recovery", "")
	initialB := runContext(contextB, secondToken, "grant:graph-second", "goal:graph", "")
	if contextCount(initialA, "nodes") != 2 || contextCount(initialA, "relationships") != 1 || contextCount(initialA, "materials") != 1 || contextCount(initialB, "nodes") != 1 || contextCount(initialB, "materials") != 1 {
		t.Fatalf("initial contexts: %v %v", initialA, initialB)
	}
	readNavigation := func(root, token, authority string) (int, history.NavigationResponse) {
		t.Helper()
		data, _ := json.Marshal(history.NavigationRequest{Root: root, Relationship: "contains", Authority: authority, Purpose: "development", Limit: 10})
		q, err := http.NewRequest(http.MethodPost, contextServer.URL+"/v1/ledgers/product/context-navigation", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		q.Header.Set("Authorization", "Bearer "+token)
		response, err := http.DefaultClient.Do(q)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var view history.NavigationResponse
		_ = json.NewDecoder(response.Body).Decode(&view)
		return response.StatusCode, view
	}
	if status, view := readNavigation("product:recovery", readerToken, "grant:observe"); status != 200 || !view.View.Complete || len(view.View.Children) != 1 || view.View.Children[0].ID != "goal:graph" || view.View.Children[0].HasChildren {
		t.Fatalf("shallow navigation: %d %+v", status, view)
	}
	if status, view := readNavigation("goal:graph", secondToken, "grant:graph-second"); status != 200 || len(view.View.Children) != 0 || !view.View.Complete {
		t.Fatalf("expanded navigation: %d %+v", status, view)
	}
	if status, _ := readNavigation("product:recovery", secondToken, "grant:observe"); status != http.StatusForbidden {
		t.Fatalf("navigation disclosure: %d", status)
	}
	interestScript := `import {LocalInterests} from './dist/core/runtime-store/interests.js';
const [dir]=process.argv.slice(1);const s=new LocalInterests(dir,'software:reader');const base={tenant:'tenant',ledger:'product',root:'product:recovery',relationship:'contains',purpose:'development',reason:'explicit',expiresAt:'2099-01-01T00:00:00.000Z'};
await s.put({...base,id:'root'});await s.put({...base,id:'child',root:'goal:graph'});if((await s.active(new Date('2030-01-01T00:00:00Z'))).length!==2)throw Error('expansion missing');await s.release('root');if((await s.active(new Date('2030-01-01T00:00:00Z'))).length!==1)throw Error('release missing');if((await s.active(new Date('2100-01-01T00:00:00Z'))).length!==0)throw Error('expiry missing');`
	interestDir := identityClientTempDir(t)
	interestClient := exec.Command("node", "--input-type=module", "-e", interestScript, interestDir)
	interestClient.Dir = "../../components/registry"
	if out, err := interestClient.CombinedOutput(); err != nil {
		t.Fatalf("local interests: %v %s", err, out)
	}
	if offline := runContext(contextA, readerToken, "grant:observe", "product:recovery", "offline"); offline["state"] != "stale" {
		t.Fatalf("offline contextual Runtime: %v", offline)
	}
	if os.Getenv("GARDEN_CONTEXT_MEASURE") == "1" {
		samples := make([]time.Duration, 30)
		var bytesRead int
		measure := history.ContextRequest{Root: "product:recovery", Relationship: "contains", Authority: "grant:observe", Purpose: "development"}
		for i := range samples {
			data, _ := json.Marshal(measure)
			q, err := http.NewRequest(http.MethodPost, contextServer.URL+"/v1/ledgers/product/context-history", bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			q.Header.Set("Authorization", "Bearer "+readerToken)
			start := time.Now()
			response, err := http.DefaultClient.Do(q)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			samples[i] = time.Since(start)
			if err != nil || response.StatusCode != 200 {
				t.Fatalf("context measurement: %d %v", response.StatusCode, err)
			}
			bytesRead += len(body)
			var page history.ContextResponse
			if err = json.Unmarshal(body, &page); err != nil {
				t.Fatal(err)
			}
			measure.Cursor = &page.Cursor
		}
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		t.Logf("illustrative loopback graph snapshot + 29 no-change continuations n=30 p50=%s p95=%s p99=%s response_body_bytes=%d", samples[14], samples[28], samples[29], bytesRead)
	}
	projection := contextgraph.New()
	replayGraph := func() {
		t.Helper()
		at, err := product.ResolveAsOf(readerCtx, domain.AsOf{})
		if err != nil {
			t.Fatal(err)
		}
		tx, err := product.OpenTx(readerCtx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		for i := int64(1); i <= at; i++ {
			op, err := tx.GetOperation(readerCtx, i)
			if err != nil {
				t.Fatal(err)
			}
			if err := projection.Apply(*op); err != nil {
				t.Fatalf("project authoritative operation %d: %v", i, err)
			}
		}
	}
	replayGraph()
	graph, err := projection.Select("product:recovery", "contains", 100)
	if err != nil || len(graph.Nodes) != 2 || len(graph.Relationships) != 1 || len(graph.Materials) != 1 {
		t.Fatalf("authoritative graph: %+v %v", graph, err)
	}
	applyGraph("approval:graph-move", domain.Intent{Kind: domain.IntentAmendLink, Payload: map[string]interface{}{"link_id": "link:graph", "from_node_id": "product:committed", "to_node_id": "goal:graph", "type": "contains"}})
	updatedA := runContext(contextA, readerToken, "grant:observe", "product:recovery", "")
	updatedB := runContext(contextB, secondToken, "grant:graph-second", "goal:graph", "")
	if updatedA["state"] != "fresh" || contextCount(updatedA, "nodes") != 1 || contextCount(updatedA, "materials") != 0 || updatedB["state"] != "fresh" || contextCount(updatedB, "materials") != 1 {
		t.Fatalf("context catch-up: %v %v", updatedA, updatedB)
	}
	// A separate short-lived actual People grant expires while the participant
	// credential remains valid; a blocked People store is unavailable, not a denial.
	_, err = governance.CreateGrant(ownerCtx, people, "tenant", governance.Grant{ID: "grant:graph-short", Subject: reader.Participant, Permission: "observe", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Second)}, clock)
	if err != nil {
		t.Fatal(err)
	}
	shortDir := identityClientTempDir(t)
	if fresh := runContext(shortDir, readerToken, "grant:graph-short", "product:recovery", ""); fresh["state"] != "fresh" {
		t.Fatalf("short-lived context grant: %v", fresh)
	}
	now = now.Add(2 * time.Second)
	if expired := runContext(shortDir, readerToken, "grant:graph-short", "product:recovery", ""); expired["state"] != "restricted" || expired["graph"] != nil {
		t.Fatalf("expired context grant: %v", expired)
	}
	now = now.Add(-2 * time.Second)
	closedPeople, err := store.NewPostgresStore(pd)
	if err != nil {
		t.Fatal(err)
	}
	if err = closedPeople.Close(); err != nil {
		t.Fatal(err)
	}
	unavailableContext := &history.ContextService{Tenant: "tenant", Ledger: "product", Store: product, Authorize: func(ctx context.Context, p auth.Principal, authority, purpose, root, relationship string) (bool, error) {
		return false, governance.CheckCredential(ctx, closedPeople, p, "product", now)
	}}
	previousServer := contextServer
	contextServer = httptest.NewServer(api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: effectService, Store: product, Tenant: "tenant"}}, ContextHistory: unavailableContext})
	if stale := runContext(contextA, readerToken, "grant:observe", "product:recovery", ""); stale["state"] != "stale" {
		t.Fatalf("unavailable context authority: %v", stale)
	}
	contextServer.Close()
	contextServer = previousServer
	if _, err := governance.RevokeGrant(ownerCtx, people, "tenant", "grant:graph-second", clock); err != nil {
		t.Fatal(err)
	}
	if denied := runContext(contextB, secondToken, "grant:graph-second", "goal:graph", ""); denied["state"] != "restricted" || denied["graph"] != nil {
		t.Fatalf("context disclosure revoked: %v", denied)
	}
	contextServer.Close()
	contextServer = httptest.NewServer(api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: effectService, Store: product, Tenant: "tenant"}}, ContextHistory: newContextService()})
	defer contextServer.Close()
	if unknown := runContext(contextA, readerToken, "grant:observe", "product:recovery", ""); unknown["state"] != "continuity-unknown" {
		t.Fatalf("restart continuity: %v", unknown)
	}
	if fresh := runContext(contextA, readerToken, "grant:observe", "product:recovery", "reestablish"); fresh["state"] != "fresh" || contextCount(fresh, "nodes") != 1 {
		t.Fatalf("authorized reestablishment: %v", fresh)
	}
	replayGraph()
	graph, err = projection.Select("product:recovery", "contains", 100)
	if err != nil || len(graph.Nodes) != 1 || len(graph.Relationships) != 0 || len(graph.Materials) != 0 {
		t.Fatalf("graph membership departure: %+v %v", graph, err)
	}
	graph, err = projection.Select("product:committed", "contains", 100)
	if err != nil || len(graph.Nodes) != 2 || len(graph.Relationships) != 1 || len(graph.Materials) != 1 {
		t.Fatalf("graph membership arrival: %+v %v", graph, err)
	}
	if released := runContext(contextA, readerToken, "grant:observe", "product:recovery", "release"); released != nil {
		t.Fatalf("released context still visible: %v", released)
	}
	if fresh := runContext(contextA, readerToken, "grant:observe", "product:recovery", ""); fresh["state"] != "fresh" || contextCount(fresh, "nodes") != 1 {
		t.Fatalf("reacquired context: %v", fresh)
	}
	// Representation-independent work across two independently authoritative
	// Ledger stores. The Work target uses the existing generic Ledger mechanics;
	// no complete Work domain validator is claimed.
	for _, g := range []governance.Grant{
		{ID: "grant:work-manager", Subject: owner.Participant, Permission: "manage", TargetLedger: "work", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(20 * time.Minute)},
		{ID: "grant:work-approver", Subject: owner.Participant, Permission: "approve", TargetLedger: "work", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(20 * time.Minute)},
		{ID: "grant:work-execute", Subject: reader.Participant, Permission: "execute", TargetLedger: "work", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(20 * time.Minute)},
	} {
		if _, err := governance.CreateGrant(ownerCtx, people, "tenant", g, clock); err != nil {
			t.Fatal(err)
		}
	}
	workReader := makePrincipal(reader.Participant, []string{"ledger.read:work", "ledger.plan", "ledger.apply"})
	workCredential := governance.Credential{ID: "credential:work-reader", Subject: workReader.Subject, Participant: workReader.Participant, Issuer: workReader.Issuer, Audience: workReader.Audience, AllowedScopes: workReader.Scopes, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	if _, err := governance.ManageCredential(ownerCtx, people, "tenant", "grant:work-manager", "work", "issue", workCredential, clock); err != nil {
		t.Fatal(err)
	}
	workReader.CredentialID = workCredential.ID
	workToken, err := auth.SignEd25519(workReader, priv)
	if err != nil {
		t.Fatal(err)
	}
	workSources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: "work", Now: clock}
	workGate := gardengate.PrincipalGate{Tenant: "tenant", Gate: gardengate.Gate{Approvals: workSources, Authority: workSources, Now: clock}, CheckCredential: func(ctx context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(ctx, people, p, "work", at)
	}}
	workService := kernel.NewService(work, planner.NewPlanner(work, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), workGate.Authorize)
	composedVerifier := verifier
	composedVerifier.CheckCredential = func(ctx context.Context, p auth.Principal, at time.Time) error {
		target := "product"
		if p.CredentialID == "credential:work-reader" {
			target = "work"
		}
		return governance.CheckCredential(ctx, people, p, target, at)
	}
	composedServer := httptest.NewServer(api.Server{Verifier: composedVerifier, Ledgers: map[string]api.Ledger{"product": {Service: effectService, Store: product, Tenant: "tenant"}, "work": {Service: workService, Store: work, Tenant: "tenant"}}})
	defer composedServer.Close()
	crossPost := func(ledger, path string, body interface{}) (int, map[string]interface{}) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		q, err := http.NewRequest(http.MethodPost, composedServer.URL+"/v1/ledgers/"+ledger+"/"+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		token := readerToken
		if ledger == "work" {
			token = workToken
		}
		q.Header.Set("Authorization", "Bearer "+token)
		response, err := http.DefaultClient.Do(q)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var result map[string]interface{}
		_ = json.NewDecoder(response.Body).Decode(&result)
		return response.StatusCode, result
	}
	approveCross := func(ledger, id, hash, approval string) {
		t.Helper()
		grantID, executeID := "grant:approver", "grant:recovery-execute"
		if ledger == "work" {
			grantID, executeID = "grant:work-approver", "grant:work-execute"
		}
		if _, err := governance.Approve(ownerCtx, people, decisions, "tenant", grantID, ledger, approval, id, hash, reader.Participant, executeID, now.Add(time.Minute), clock); err != nil {
			t.Fatal(err)
		}
	}
	workChange := func(approval string, intent domain.Intent) {
		t.Helper()
		status, plan := crossPost("work", "plan", map[string]interface{}{"intents": []domain.Intent{intent}})
		if status != 200 {
			t.Fatalf("work plan: %d %v", status, plan)
		}
		id, hash := plan["id"].(string), plan["hash"].(string)
		approveCross("work", id, hash, approval)
		if status, value := crossPost("work", "apply", map[string]string{"plan_id": id, "plan_hash": hash, "approval_id": approval}); status != 200 {
			t.Fatalf("work apply: %d %v", status, value)
		}
	}
	workChange("approval:work-seed", domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "work:representation", "title": "Work original", "meta": map[string]interface{}{"category": "synthetic"}}})
	composedDir := identityClientTempDir(t)
	runComposed := func(mode string, input interface{}) map[string]interface{} {
		t.Helper()
		encoded, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("node", "testdata/composed_runtime.mjs", composedDir, composedServer.URL, mode)
		cmd.Env = append(os.Environ(), "FIXTURE_TOKEN="+readerToken, "FIXTURE_WORK_TOKEN="+workToken, "FIXTURE_INPUT="+string(encoded))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("composed Runtime %s: %v %s", mode, err, out)
		}
		var result map[string]interface{}
		if err = json.Unmarshal(out, &result); err != nil {
			t.Fatalf("composed Runtime output: %v %s", err, out)
		}
		return result
	}
	capture := runComposed("capture", map[string]interface{}{})
	productDraft := capture["product"].(map[string]interface{})["id"].(string)
	workDraft := capture["work"].(map[string]interface{})["id"].(string)
	if capture["derived"].(map[string]interface{})["state"] != "interpretation-required" || len(capture["retained"].(map[string]interface{})["views"].(map[string]interface{})) != 2 {
		t.Fatalf("interest or derived semantics: %v", capture)
	}
	releasedContext := capture["released"].(map[string]interface{})
	if len(releasedContext["views"].(map[string]interface{})) != 1 || len(releasedContext["edits"].([]interface{})) != 2 {
		t.Fatalf("release discarded provisional work: %v", releasedContext)
	}
	// An independent authorized Work change conflicts only with its own draft.
	workChange("approval:work-independent", domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:representation", "title": "Work changed independently", "meta": map[string]interface{}{"category": "synthetic"}}})
	planned := runComposed("plan", map[string]string{"product": productDraft, "work": workDraft})
	if planned["work"].(map[string]interface{})["state"] != "conflict" || planned["product"].(map[string]interface{})["state"] != "planned" {
		t.Fatalf("independent conflict: %v", planned)
	}
	replanned := runComposed("replan", map[string]interface{}{})
	newWorkDraft := replanned["draft"].(map[string]interface{})["id"].(string)
	productPlan := planned["product"].(map[string]interface{})["plan"].(map[string]interface{})
	workPlan := replanned["plan"].(map[string]interface{})["plan"].(map[string]interface{})
	pid, phash := productPlan["id"].(string), productPlan["hash"].(string)
	wid, whash := workPlan["id"].(string), workPlan["hash"].(string)
	approveCross("product", pid, phash, "approval:composed-product")
	if value := runComposed("execute", map[string]string{"id": productDraft, "approval": "approval:composed-product"}); value["state"] != "confirmed" {
		t.Fatalf("Runtime Product execution: %v", value)
	}
	if progress := runComposed("progress", map[string]interface{}{}); progress["state"] != "partially-completed" {
		t.Fatalf("cross-Ledger progress: %v", progress)
	}
	// Product is committed while Work remains unapproved: this is partial, not
	// an atomic cross-Ledger outcome.
	if status, value := crossPost("work", "apply", map[string]string{"plan_id": wid, "plan_hash": whash, "approval_id": "approval:not-approved"}); status == 200 {
		t.Fatalf("unapproved Work effect: %v", value)
	}
	approveCross("work", wid, whash, "approval:composed-work")
	if value := runComposed("execute", map[string]string{"id": newWorkDraft, "approval": "approval:composed-work"}); value["state"] != "confirmed" {
		t.Fatalf("Runtime Work execution: %v", value)
	}
	completed := runComposed("reconcile", map[string]string{"product": productDraft, "work": newWorkDraft})
	if completed["product"].(map[string]interface{})["state"] != "confirmed" || completed["work"].(map[string]interface{})["state"] != "confirmed" {
		t.Fatalf("independent receipts: %v", completed)
	}
	contextValue := completed["context"].(map[string]interface{})
	summary := contextValue["derived"].(map[string]interface{})
	if summary["value"] != "Product revised / Work revised" {
		t.Fatalf("derived context not recomputed: %v", contextValue)
	}
	// The Product domain registers another mapping without modifying the
	// generic Runtime change tracker. It changes the description while
	// preserving the already-authorized title and remaining metadata.
	mapped := runComposed("description", map[string]interface{}{})
	mappedDraft := mapped["draft"].(map[string]interface{})["id"].(string)
	mappedPlan := mapped["plan"].(map[string]interface{})["plan"].(map[string]interface{})
	approveCross("product", mappedPlan["id"].(string), mappedPlan["hash"].(string), "approval:description-mapping")
	if result := runComposed("execute", map[string]string{"id": mappedDraft, "approval": "approval:description-mapping"}); result["state"] != "confirmed" {
		t.Fatalf("registered Product mapping: %v", result)
	}
	q, err := http.NewRequest(http.MethodGet, composedServer.URL+"/v1/ledgers/product/node?id=product%3Arecovery", nil)
	if err != nil {
		t.Fatal(err)
	}
	q.Header.Set("Authorization", "Bearer "+readerToken)
	response, err := http.DefaultClient.Do(q)
	if err != nil {
		t.Fatal(err)
	}
	var nodeResult map[string]interface{}
	err = json.NewDecoder(response.Body).Decode(&nodeResult)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("mapped read: %d %v", response.StatusCode, err)
	}
	nodeValue := nodeResult["node"].(map[string]interface{})
	metadata := nodeValue["meta"].(map[string]interface{})["data"].(map[string]interface{})
	if nodeValue["title"] != "Product revised" || metadata["description"] != "Updated purpose evidence" {
		t.Fatalf("mapped effect: %v", nodeValue)
	}
	// Revoking Work disclosure withholds its source; refreshing and
	// recomputing context cannot append Product or Work effects.
	productBefore, err := product.ResolveAsOf(readerCtx, domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	workBefore, err := work.ResolveAsOf(readerCtx, domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = governance.ManageCredential(ownerCtx, people, "tenant", "grant:work-manager", "work", "revoke", workCredential, clock); err != nil {
		t.Fatal(err)
	}
	restricted := runComposed("refresh", map[string]interface{}{})
	views := restricted["context"].(map[string]interface{})["views"].(map[string]interface{})
	workView := views[`["work","work:representation"]`].(map[string]interface{})
	if workView["state"] != "restricted" || workView["source"] != nil {
		t.Fatalf("revoked disclosure: %v", workView)
	}
	findings := restricted["context"].(map[string]interface{})["derived"].(map[string]interface{})["findings"].([]interface{})
	foundRestricted := false
	for _, raw := range findings {
		f := raw.(map[string]interface{})
		if f["assessment"] == "outside-authority" {
			foundRestricted = true
		}
	}
	if !foundRestricted {
		t.Fatalf("derived finding not recalculated: %v", findings)
	}
	productAfter, err := product.ResolveAsOf(readerCtx, domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	workAfter, err := work.ResolveAsOf(readerCtx, domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	if productBefore != productAfter || workBefore != workAfter {
		t.Fatal("refresh produced an authoritative effect")
	}
	if os.Getenv("GARDEN_COMPOSED_MEASURE") == "1" {
		t.Logf("illustrative two-source Runtime milliseconds capture=%v planning=%v reconciliation=%v", capture["measures"], planned["measures"], completed["measures"])
	}
	checkRuntimeScript := `import { LocalPlanStaging } from './dist/core/runtime-store/local-plan-staging.js';
const [directory,base,first,second]=process.argv.slice(1);
const p=JSON.stringify(['tenant','product','runtime:original',base,undefined,undefined,'legacy',undefined,undefined]);
const s=new LocalPlanStaging(directory,p);
const a=await s.getWriteStatus(s.stagedId('product',first)),b=await s.getWriteStatus(s.stagedId('product',second));
if(a?.state!=='terminal-non-effect'||b?.state!=='confirmed') throw new Error('Runtime outcomes not retained');`
	checkRuntime := exec.Command("node", "--input-type=module", "-e", checkRuntimeScript, runtimeDir, runtimeBase, plan.ID, lossID)
	checkRuntime.Dir = "../../components/registry"
	if out, err := checkRuntime.CombinedOutput(); err != nil {
		t.Fatalf("restarted Runtime read: %v %s", err, out)
	}
	req.Action = gardengate.Cancel
	d, e = gate.Evaluate(readerCtx, req)
	if e != nil || d.Outcome != gardengate.LifecycleDeny {
		t.Fatalf("inspection granted cancellation: %+v %v", d, e)
	}
	if status := postLifecycle(req); status != http.StatusForbidden {
		t.Fatalf("HTTP cancellation: %d", status)
	}
	revokedStatus, revokedPlan := post("plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "product:revoked", "title": "Revoked", "meta": productMeta("Check revoked execution")}}}}, actorToken)
	if revokedStatus != 200 {
		t.Fatalf("revoked test plan: %d %v", revokedStatus, revokedPlan)
	}
	revokedID, idOK := revokedPlan["id"].(string)
	revokedHash, hashOK := revokedPlan["hash"].(string)
	if !idOK || !hashOK {
		t.Fatal("revoked test plan identity missing")
	}
	if _, e = governance.Approve(ownerCtx, people, decisions, "tenant", "grant:approver", "product", "approval:revoked", revokedID, revokedHash, actor.Participant, "grant:execute", now.Add(time.Minute), clock); e != nil {
		t.Fatal(e)
	}
	if _, e = governance.RevokeGrant(ownerCtx, people, "tenant", "grant:execute", clock); e != nil {
		t.Fatal(e)
	}
	if status, value := post("apply", map[string]string{"plan_id": revokedID, "plan_hash": revokedHash, "approval_id": "approval:revoked"}, actorToken); status == 200 {
		t.Fatalf("revoked execution applied: %v", value)
	}
	revokedOutcome := req
	revokedOutcome.Action = gardengate.Reconcile
	revokedOutcome.PlanID, revokedOutcome.PlanHash = revokedID, revokedHash
	if status, value := post("plan-outcome", revokedOutcome, readerToken); status != 200 || value["state"] != "unknown" {
		t.Fatalf("denial misclassified as terminal: %d %v", status, value)
	}
	req.Action = gardengate.Recover
	if d, e = gate.Evaluate(readerCtx, req); e == nil && d.Outcome == gardengate.LifecycleAllow {
		t.Fatalf("inspection granted intervention: %+v %v", d, e)
	}
	broken, e := store.NewPostgresStore(pd)
	if e != nil {
		t.Fatal(e)
	}
	if e = broken.Close(); e != nil {
		t.Fatal(e)
	}
	unavailablePolicy := pg
	unavailablePolicy.People = broken
	unavailableGate := gardengate.LifecycleGate{Tenant: "tenant", Now: clock, Policy: unavailablePolicy}
	req.Action = gardengate.Inspect
	if _, e = unavailableGate.Evaluate(readerCtx, req); e == nil {
		t.Fatal("unavailable People Ledger authorized inspection")
	}
	// A genuine time-bounded People grant ceases to authorize inspection even
	// while the participant credential remains valid.
	_, e = governance.CreateGrant(ownerCtx, people, "tenant", governance.Grant{ID: "grant:short-observe", Subject: reader.Participant, Permission: "observe", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Second)}, clock)
	if e != nil {
		t.Fatal(e)
	}
	expiring := req
	expiring.Action, expiring.Authority = gardengate.Inspect, "grant:short-observe"
	if d, e = gate.Evaluate(readerCtx, expiring); e != nil || d.Outcome != gardengate.LifecycleAllow {
		t.Fatalf("time-bounded grant before expiry: %+v %v", d, e)
	}
	now = now.Add(2 * time.Second)
	if d, e = gate.Evaluate(readerCtx, expiring); e != nil || d.Outcome != gardengate.LifecycleDeny {
		t.Fatalf("expired People grant: %+v %v", d, e)
	}
	now = now.Add(-2 * time.Second)
	if _, e = governance.RevokeGrant(ownerCtx, people, "tenant", "grant:observe", clock); e != nil {
		t.Fatal(e)
	}
	req.Action = gardengate.Inspect
	d, e = gate.Evaluate(readerCtx, req)
	if e != nil || d.Outcome != gardengate.LifecycleDeny {
		t.Fatalf("revoked inspection: %+v %v", d, e)
	}
	if status := postLifecycle(req); status != http.StatusForbidden {
		t.Fatalf("revoked HTTP inspection: %d", status)
	}
	restrictedOutcome := req
	restrictedOutcome.Action = gardengate.Reconcile
	if status, value := post("plan-outcome", restrictedOutcome, readerToken); status != http.StatusForbidden {
		t.Fatalf("revoked recovery observation: %d %v", status, value)
	}
	now = now.Add(6 * time.Minute)
	if _, e = gate.Evaluate(readerCtx, req); e == nil {
		t.Fatal("expired principal authorized inspection")
	}
}
