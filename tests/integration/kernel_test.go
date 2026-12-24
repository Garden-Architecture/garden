package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/coordination"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/foundation"
	"garden.local/architecture/internal/gardengate"
	"garden.local/architecture/internal/genesis"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
	"github.com/google/uuid"
	_ "github.com/lib/pq"
)

func TestLocalFoundationRetainsIndependentReceiptsOnRetry(t *testing.T) {
	_, peopleDSN := database(t)
	_, productDSN := database(t)
	people, err := store.NewPostgresStore(peopleDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer people.Close()
	product, err := store.NewPostgresStore(productDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer product.Close()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p := auth.Principal{Subject: "owner-service", Participant: "person:owner", Tenant: "fixture", Issuer: "issuer", Audience: "garden", Scopes: []string{"garden.genesis", "people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	token, err := auth.SignEd25519(p, private)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := (auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}).Authenticate(context.Background(), token, "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	first, err := foundation.EstablishLocalFoundation(ctx, people, product, "fixture", "person:owner", "grant:manager", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if first.GenesisOperation == "" || first.ManagerOperation == "" || !first.ProductBound {
		t.Fatal("foundation receipts missing")
	}
	if _, err = people.DB().Exec(`DELETE FROM nodes WHERE node_id='grant:manager'`); err != nil {
		t.Fatal(err)
	}
	retry, err := foundation.EstablishLocalFoundation(ctx, people, product, "fixture", "person:owner", "grant:manager", func() time.Time { return now })
	if err != nil || retry != first {
		t.Fatalf("retry mismatch: %+v %v", retry, err)
	}
	if _, err = foundation.EstablishLocalFoundation(ctx, people, product, "fixture", "person:other", "grant:manager", func() time.Time { return now }); err == nil {
		t.Fatal("owner impersonation accepted")
	}
	handler := &foundation.Handler{Verifier: auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}, People: people, Product: product, Tenant: "fixture", Owner: "person:owner", ManagerID: "grant:manager", Now: func() time.Time { return now }}
	req := httptest.NewRequest(http.MethodPost, "/v1/administration/foundation", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"status":"established"`) {
		t.Fatalf("foundation handler: %d %s", res.Code, res.Body.String())
	}
	p.Scopes = []string{"ledger.apply"}
	participant, err := auth.SignEd25519(p, private)
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "/v1/administration/foundation", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+participant)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusForbidden {
		t.Fatal("participant established foundation")
	}
}

func TestLocalFoundationReportsPartialCommitOnIdentityConflict(t *testing.T) {
	_, peopleDSN := database(t)
	_, productDSN := database(t)
	people, err := store.NewPostgresStore(peopleDSN)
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
	p := auth.Principal{Subject: "owner", Participant: "person:owner", Tenant: "fixture", Issuer: "issuer", Audience: "garden", Scopes: []string{"garden.genesis", "people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token, err := auth.SignEd25519(p, private)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := (auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}).Authenticate(context.Background(), token, "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	if err = ledgeridentity.BindNew(ctx, product, ledgeridentity.Identity{Tenant: "fixture", Ledger: "other", Validator: "other"}, now); err != nil {
		t.Fatal(err)
	}
	receipt, err := foundation.EstablishLocalFoundation(ctx, people, product, "fixture", "person:owner", "grant:manager", func() time.Time { return now })
	if err == nil || receipt.GenesisOperation == "" || receipt.ManagerOperation == "" || receipt.ProductBound {
		t.Fatalf("partial outcome not disclosed: %+v %v", receipt, err)
	}
}

func TestScopedPostgresRolesCannotAlterAuthoritySchema(t *testing.T) {
	db, raw := database(t)
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	schema := u.Query().Get("search_path")
	role := "ga_reader_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	password := strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := db.Exec(`CREATE ROLE ` + role + ` LOGIN PASSWORD '` + password + `'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(`DROP OWNED BY ` + role); err != nil {
			t.Error(err)
		}
		if _, err := db.Exec(`DROP ROLE ` + role); err != nil {
			t.Error(err)
		}
	})
	if _, err := db.Exec(`GRANT USAGE ON SCHEMA ` + schema + ` TO ` + role); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`GRANT SELECT ON ALL TABLES IN SCHEMA ` + schema + ` TO ` + role); err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, password)
	reader, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var count int
	if err = reader.QueryRow(`SELECT count(*) FROM operations`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if _, err = reader.Exec(`CREATE TABLE unauthorized(id int)`); err == nil {
		t.Fatal("reader created a table")
	}
	if _, err = reader.Exec(`INSERT INTO namespaces(namespace_id,name) VALUES ('unauthorized','unauthorized')`); err == nil {
		t.Fatal("reader inserted authority data")
	}
}

// The schema is created in a loopback-only synthetic database and never touches
// any existing schema. These tests must never run against a real database.
func database(t *testing.T) (*sql.DB, string) {
	t.Helper()
	raw := os.Getenv("GARDEN_TEST_DATABASE_URL")
	if raw == "" {
		if os.Getenv("GARDEN_REQUIRE_POSTGRES") == "1" {
			t.Fatal("GARDEN_TEST_DATABASE_URL required")
		}
		t.Skip("isolated PostgreSQL not configured")
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "postgres" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") || u.Path != "/garden_test" || u.User == nil || u.User.Username() != "garden_test" {
		t.Fatal("refusing non-synthetic test database")
	}
	admin, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	if err = admin.Ping(); err != nil {
		t.Fatal(err)
	}
	schema := "ga_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err = admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Error(err)
		}
		admin.Close()
	})
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, name := range []string{"0001_init.sql", "0002_proposal_resolutions.sql", "0003_operation_command_metadata.sql", "0004_recorded_time.sql", "0005_genesis.sql", "0006_genesis_authority.sql", "0007_ledger_identity.sql", "0008_optional_material_attributes.sql", "0009_authorization_evidence.sql", "0010_operation_validator_context.sql", "0011_validator_transition_guard.sql", "0012_initial_validator_guard.sql", "0013_dpop_replay.sql"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "migrations", name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(string(b)); err != nil {
			t.Fatalf("migration %s: %v", name, err)
		}
	}
	return db, u.String()
}

func TestPostgresGovernedChange(t *testing.T) {
	db, dsn := database(t)
	ctx := context.Background()
	st, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pl := planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher())
	pe := policy.NewEngine()
	allow := func(_ context.Context, req kernel.ApplyRequest, _ domain.Plan) error {
		if req.ActorID != "executor" {
			return fmt.Errorf("denied")
		}
		return nil
	}
	svc := kernel.NewService(st, pl, pe, allow)
	plan := func(id string) *domain.Plan {
		t.Helper()
		p, e := svc.Plan(ctx, kernel.PlanRequest{ActorID: "proposer", Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": "Synthetic"}}}})
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	count := func() int {
		t.Helper()
		var n int
		if e := db.QueryRow("SELECT count(*) FROM operations").Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	apply := func(s kernel.Service, p *domain.Plan, actor string) error {
		_, e := s.Apply(ctx, kernel.ApplyRequest{ActorID: actor, PlanID: p.ID, PlanHash: p.Hash})
		return e
	}
	first, stale := plan("node:first"), plan("node:stale")
	if count() != 0 {
		t.Fatal("planning mutated authoritative history")
	}
	if e := apply(kernel.NewService(st, pl, pe, nil), first, "executor"); e == nil {
		t.Fatal("missing authority allowed")
	}
	if e := apply(svc, first, "intruder"); e == nil {
		t.Fatal("unauthorised actor allowed")
	}
	if count() != 0 {
		t.Fatal("denial mutated history")
	}
	if e := apply(svc, first, "executor"); e != nil {
		t.Fatal(e)
	}
	if e := apply(svc, stale, "executor"); e == nil {
		t.Fatal("stale plan allowed")
	}
	receipt, e := svc.Apply(ctx, kernel.ApplyRequest{ActorID: "executor", PlanID: first.ID, PlanHash: first.Hash})
	if e != nil || receipt.Seq != 1 {
		t.Fatalf("authorized retry did not return original receipt: %#v %v", receipt, e)
	}
	if _, e = svc.Apply(ctx, kernel.ApplyRequest{ActorID: "intruder", PlanID: first.ID, PlanHash: first.Hash}); e == nil {
		t.Fatal("unauthorized retry received receipt")
	}
	if _, e = svc.Apply(ctx, kernel.ApplyRequest{ActorID: "executor", PlanID: first.ID, PlanHash: "tampered"}); e == nil {
		t.Fatal("modified retry received receipt")
	}
	if count() != 1 {
		t.Fatal("stale or replay changed history")
	}
	tx, err := st.OpenTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.GetNode(ctx, "node:first", 0); err == nil {
		t.Fatal("node visible before creation")
	}
	if _, err = tx.GetNode(ctx, "node:first", 1); err != nil {
		t.Fatal(err)
	}
	tampered := plan("node:tampered")
	if _, err = db.Exec("UPDATE plans SET expanded_json = jsonb_set(expanded_json, '{0,payload,title}', '\"Changed\"') WHERE plan_id=$1", tampered.ID); err != nil {
		t.Fatal(err)
	}
	if e := apply(svc, tampered, "executor"); e == nil {
		t.Fatal("modified exact plan allowed")
	}
	if count() != 1 {
		t.Fatal("tampering changed history")
	}
	metadataTampered := plan("node:metadata")
	if _, err = db.Exec(`UPDATE plans SET class=class+1 WHERE plan_id=$1`, metadataTampered.ID); err != nil {
		t.Fatal(err)
	}
	if e := apply(svc, metadataTampered, "executor"); e == nil {
		t.Fatal("modified plan class allowed")
	}
	if count() != 1 {
		t.Fatal("modified plan metadata changed history")
	}
	duplicate := plan("node:first")
	if e := apply(svc, duplicate, "executor"); e == nil {
		t.Fatal("existing node replaced")
	}
	if count() != 1 {
		t.Fatal("failed transaction changed history")
	}
}

func TestPostgresConcurrentPlans(t *testing.T) {
	db, dsn := database(t)
	ctx := context.Background()
	st, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil })
	plans := make([]*domain.Plan, 2)
	for i := range plans {
		plans[i], err = svc.Plan(ctx, kernel.PlanRequest{ActorID: "proposer", Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": fmt.Sprintf("node:%d", i), "title": "Synthetic"}}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	results := make(chan error, 2)
	for _, p := range plans {
		go func(p *domain.Plan) {
			_, e := svc.Apply(ctx, kernel.ApplyRequest{ActorID: "executor", PlanID: p.ID, PlanHash: p.Hash})
			results <- e
		}(p)
	}
	successes := 0
	for range plans {
		if <-results == nil {
			successes++
		}
	}
	var count int
	if err := db.QueryRow("SELECT count(*) FROM operations").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if successes != 1 || count != 1 {
		t.Fatalf("got %d successes and %d operations", successes, count)
	}
}

func TestPostgresInvalidBatchRollsBack(t *testing.T) {
	db, dsn := database(t)
	ctx := context.Background()
	st, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil })
	p, err := svc.Plan(ctx, kernel.PlanRequest{ActorID: "proposer", Intents: []domain.Intent{
		{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "node:temporary", "title": "Temporary"}},
		{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:invalid", "from_node_id": "node:temporary", "to_node_id": "node:missing", "type": "relates"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Apply(ctx, kernel.ApplyRequest{ActorID: "executor", PlanID: p.ID, PlanHash: p.Hash}); err == nil {
		t.Fatal("invalid batch accepted")
	}
	var nodes, operations int
	if err = db.QueryRow("SELECT count(*) FROM nodes").Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRow("SELECT count(*) FROM operations").Scan(&operations); err != nil {
		t.Fatal(err)
	}
	if nodes != 0 || operations != 0 {
		t.Fatalf("partial batch persisted: %d nodes, %d operations", nodes, operations)
	}
}

// Adapted from Futurematic Core's temporal amendment scenario; extends it to
// first-class relationship identity, lifecycle, projection corruption and provenance.
func TestHistorySurvivesAmendmentsAndProjectionCorruption(t *testing.T) {
	db, dsn := database(t)
	ctx := context.Background()
	st, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil })
	apply := func(intents ...domain.Intent) *domain.Operation {
		t.Helper()
		p, e := svc.Plan(ctx, kernel.PlanRequest{ActorID: "proposer", Intents: intents})
		if e != nil {
			t.Fatal(e)
		}
		op, e := svc.Apply(ctx, kernel.ApplyRequest{ActorID: "executor", PlanID: p.ID, PlanHash: p.Hash})
		if e != nil {
			t.Fatal(e)
		}
		if op.RecordedAt.IsZero() {
			t.Fatal("recorded time absent")
		}
		return op
	}
	node := func(id, title string) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title}}
	}
	apply(node("a", "Original"), node("b", "B"), node("c", "C"))
	first := apply(domain.Intent{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "r1", "from_node_id": "a", "to_node_id": "b", "type": "related", "meta": map[string]interface{}{"evidence": "first"}}})
	apply(domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "a", "title": "Amended"}})
	second := apply(domain.Intent{Kind: domain.IntentAmendLink, Payload: map[string]interface{}{"link_id": "r1", "from_node_id": "a", "to_node_id": "c", "type": "related", "meta": map[string]interface{}{"evidence": "second"}}})
	retired := apply(domain.Intent{Kind: domain.IntentRetireLink, Payload: map[string]interface{}{"link_id": "r1"}})
	restored := apply(domain.Intent{Kind: domain.IntentRestoreLink, Payload: map[string]interface{}{"link_id": "r1"}})
	if first.RecordedAt.After(second.RecordedAt) {
		t.Fatal("recorded order inverted")
	}
	if _, err = db.Exec(`UPDATE nodes SET title='corrupt' WHERE node_id='a'`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`UPDATE links SET to_node_id='b' WHERE link_id='r1'`); err != nil {
		t.Fatal(err)
	}
	tx, err := st.OpenTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	oldNode, err := tx.GetNode(ctx, "a", first.Seq)
	if err != nil || oldNode.Title != "Original" {
		t.Fatalf("old node: %#v %v", oldNode, err)
	}
	newNode, err := tx.GetNode(ctx, "a", restored.Seq)
	if err != nil || newNode.Title != "Amended" {
		t.Fatalf("new node: %#v %v", newNode, err)
	}
	oldLink, err := tx.GetLink(ctx, "r1", first.Seq)
	if err != nil || oldLink.ToNodeID != "b" {
		t.Fatalf("old relationship: %#v %v", oldLink, err)
	}
	oldIncoming, err := tx.GetLinksTo(ctx, "b", nil, nil, first.Seq)
	if err != nil || len(oldIncoming) != 1 || oldIncoming[0].ID != "r1" {
		t.Fatalf("historical incoming: %#v %v", oldIncoming, err)
	}
	currentIncoming, err := tx.GetLinksTo(ctx, "c", nil, nil, restored.Seq)
	if err != nil || len(currentIncoming) != 1 || currentIncoming[0].ID != "r1" {
		t.Fatalf("current incoming: %#v %v", currentIncoming, err)
	}
	recordedPosition, err := st.ResolveAsOf(ctx, domain.AsOf{Time: &first.RecordedAt})
	if err != nil || recordedPosition != first.Seq {
		t.Fatalf("recorded time: %d %v", recordedPosition, err)
	}
	newLink, err := tx.GetLink(ctx, "r1", second.Seq)
	if err != nil || newLink.ToNodeID != "c" || newLink.Meta["evidence"] != "second" {
		t.Fatalf("amended relationship: %#v %v", newLink, err)
	}
	if _, err = tx.GetLink(ctx, "r1", retired.Seq); err == nil {
		t.Fatal("retired relationship visible")
	}
	restoredLink, err := tx.GetLink(ctx, "r1", restored.Seq)
	if err != nil || restoredLink.ID != "r1" || restoredLink.ToNodeID != "c" {
		t.Fatalf("restored relationship: %#v %v", restoredLink, err)
	}
	recorded, err := tx.GetOperation(ctx, second.Seq)
	if err != nil || recorded.PlanID == "" || recorded.ActorID != "executor" || recorded.RecordedAt.IsZero() {
		t.Fatalf("provenance: %#v %v", recorded, err)
	}
	if _, err = db.Exec(`UPDATE operations SET actor_id='forged' WHERE seq=$1`, second.Seq); err == nil {
		t.Fatal("operation update allowed")
	}
	if _, err = db.Exec(`DELETE FROM operations WHERE seq=$1`, second.Seq); err == nil {
		t.Fatal("operation deletion allowed")
	}
	if err = st.RebuildGraphProjections(ctx); err != nil {
		t.Fatal(err)
	}
	var title, target string
	if err = db.QueryRow(`SELECT title FROM nodes WHERE node_id='a'`).Scan(&title); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRow(`SELECT to_node_id FROM links WHERE link_id='r1'`).Scan(&target); err != nil {
		t.Fatal(err)
	}
	if title != "Amended" || target != "c" {
		t.Fatalf("bad rebuild: %s %s", title, target)
	}
}

type approvalFixture struct{ approval gardengate.Approval }

func (a *approvalFixture) ResolveApproval(_ context.Context, id string) (gardengate.Approval, error) {
	if id != a.approval.ID {
		return gardengate.Approval{}, fmt.Errorf("unknown decision")
	}
	return a.approval, nil
}

type authorityFixture struct{ allow bool }

func (a *authorityFixture) CheckExecution(_ context.Context, _ string, _ string, _ domain.Plan) (bool, error) {
	return a.allow, nil
}

// Based on Futurematic Core's validateApproval: approval binds the plan and is
// rechecked immediately before execution. Sources here are synthetic fixtures.
func TestGateRechecksApprovalAndAuthorityAtPostgresEffect(t *testing.T) {
	db, dsn := database(t)
	ctx := context.Background()
	st, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	approvals := &approvalFixture{}
	authority := &authorityFixture{allow: true}
	gate := gardengate.Gate{Approvals: approvals, Authority: authority, Now: func() time.Time { return now }}
	svc := kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize)
	p, err := svc.Plan(ctx, kernel.PlanRequest{ActorID: "proposer", Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "gated", "title": "Gated"}}}})
	if err != nil {
		t.Fatal(err)
	}
	approvals.approval = gardengate.Approval{ID: "decision:1", PlanID: p.ID, PlanHash: p.Hash, Approver: "approver", Executor: "executor", AuthorityVersion: "v1", ExpiresAt: now.Add(time.Minute), Approved: true}
	request := kernel.ApplyRequest{ActorID: "executor", PlanID: p.ID, PlanHash: p.Hash, ResolutionID: "decision:1"}
	try := func() error { _, e := svc.Apply(ctx, request); return e }
	approvals.approval.PlanHash = "wrong"
	if try() == nil {
		t.Fatal("wrong approval hash accepted")
	}
	approvals.approval.PlanHash = p.Hash
	approvals.approval.ExpiresAt = now
	if try() == nil {
		t.Fatal("expired approval accepted")
	}
	approvals.approval.ExpiresAt = now.Add(time.Minute)
	authority.allow = false
	if try() == nil {
		t.Fatal("revoked execution authority accepted")
	}
	authority.allow = true
	request.ActorID = "other"
	if try() == nil {
		t.Fatal("wrong executor accepted")
	}
	request.ActorID = "executor"
	var n int
	if err = db.QueryRow("SELECT count(*) FROM operations").Scan(&n); err != nil || n != 0 {
		t.Fatalf("denial mutated history: %d %v", n, err)
	}
	if err = try(); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRow("SELECT count(*) FROM operations").Scan(&n); err != nil || n != 1 {
		t.Fatalf("approved apply missing: %d %v", n, err)
	}
}

func TestProjectionCorruptionBlocksAuthoritativeApply(t *testing.T) {
	db, dsn := database(t)
	ctx := context.Background()
	st, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil })
	makePlan := func(intent domain.Intent) *domain.Plan {
		t.Helper()
		p, e := svc.Plan(ctx, kernel.PlanRequest{ActorID: "proposer", Intents: []domain.Intent{intent}})
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	run := func(p *domain.Plan) error {
		_, e := svc.Apply(ctx, kernel.ApplyRequest{ActorID: "executor", PlanID: p.ID, PlanHash: p.Hash})
		return e
	}
	initial := makePlan(domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "node:1", "title": "original"}})
	if e := run(initial); e != nil {
		t.Fatal(e)
	}
	planned := makePlan(domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "node:1", "title": "correct"}})
	if _, err = db.Exec(`UPDATE nodes SET title='corrupt' WHERE node_id='node:1'`); err != nil {
		t.Fatal(err)
	}
	if e := run(planned); e == nil {
		t.Fatal("apply accepted corrupted projection")
	}
	var count int
	if err = db.QueryRow(`SELECT count(*) FROM operations`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("history changed: %d %v", count, err)
	}
	if err = st.RebuildGraphProjections(ctx); err != nil {
		t.Fatal(err)
	}
	if e := run(planned); e != nil {
		t.Fatalf("apply after rebuild: %v", e)
	}
}

func TestMaterialHistoryAndProjectionIntegrity(t *testing.T) {
	db, dsn := database(t)
	ctx := context.Background()
	st, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil })
	plan := func(intent domain.Intent) *domain.Plan {
		t.Helper()
		p, e := svc.Plan(ctx, kernel.PlanRequest{ActorID: "proposer", Intents: []domain.Intent{intent}})
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	apply := func(p *domain.Plan) *domain.Operation {
		t.Helper()
		op, e := svc.Apply(ctx, kernel.ApplyRequest{ActorID: "executor", PlanID: p.ID, PlanHash: p.Hash})
		if e != nil {
			t.Fatal(e)
		}
		return op
	}
	apply(plan(domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "n", "title": "Node"}}))
	mat := func(kind, url string) domain.Intent {
		return domain.Intent{Kind: kind, Payload: map[string]interface{}{"material_id": "m", "node_id": "n", "content_ref": url, "media_type": "text/plain", "byte_size": float64(8), "meta": map[string]interface{}{"title": url}}}
	}
	first := apply(plan(mat(domain.IntentCreateMaterial, "https://example.invalid/old")))
	second := apply(plan(mat(domain.IntentAmendMaterial, "https://example.invalid/new")))
	retired := apply(plan(domain.Intent{Kind: domain.IntentRetireMaterial, Payload: map[string]interface{}{"material_id": "m"}}))
	restored := apply(plan(domain.Intent{Kind: domain.IntentRestoreMaterial, Payload: map[string]interface{}{"material_id": "m"}}))
	next := plan(domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "n", "title": "changed"}})
	if _, err = db.Exec(`UPDATE materials SET content_ref='corrupt' WHERE material_id='m'`); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Plan(ctx, kernel.PlanRequest{ActorID: "proposer", Intents: []domain.Intent{{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "n", "title": "changed"}}}}); err == nil {
		t.Fatal("planning accepted corrupt material")
	}
	if _, err = svc.Apply(ctx, kernel.ApplyRequest{ActorID: "executor", PlanID: next.ID, PlanHash: next.Hash}); err == nil {
		t.Fatal("corrupt material influenced write")
	}
	tx, err := st.OpenTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	old, err := tx.GetMaterial(ctx, "m", first.Seq)
	if err != nil || old.ContentRef != "https://example.invalid/old" {
		t.Fatalf("old: %#v %v", old, err)
	}
	newMat, err := tx.GetMaterial(ctx, "m", second.Seq)
	if err != nil || newMat.ContentRef != "https://example.invalid/new" {
		t.Fatalf("new: %#v %v", newMat, err)
	}
	if _, err = tx.GetMaterial(ctx, "m", retired.Seq); err == nil {
		t.Fatal("retired material visible")
	}
	materials, err := tx.GetMaterialsForNode(ctx, "n", restored.Seq)
	if err != nil || len(materials) != 1 || materials[0].ContentRef != "https://example.invalid/new" {
		t.Fatalf("restored: %#v %v", materials, err)
	}
	if err = st.RebuildGraphProjections(ctx); err != nil {
		t.Fatal(err)
	}
	apply(next)
}

func TestSeparateSchemasKeepIndependentHistories(t *testing.T) {
	dbA, dsnA := database(t)
	_, dsnB := database(t)
	ctx := context.Background()
	a, err := store.NewPostgresStore(dsnA)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := store.NewPostgresStore(dsnB)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	service := func(st *store.PostgresStore, actor string) kernel.Service {
		return kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(_ context.Context, req kernel.ApplyRequest, _ domain.Plan) error {
			if req.ActorID != actor {
				return fmt.Errorf("authority denied")
			}
			return nil
		})
	}
	sa, sb := service(a, "executor-a"), service(b, "executor-b")
	plan := func(s kernel.Service, title string) *domain.Plan {
		t.Helper()
		p, e := s.Plan(ctx, kernel.PlanRequest{ActorID: "proposer", Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "same-id", "title": title}}}})
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	pa, pb := plan(sa, "Ledger A"), plan(sb, "Ledger B")
	if _, err = sa.Apply(ctx, kernel.ApplyRequest{ActorID: "executor-b", PlanID: pa.ID, PlanHash: pa.Hash}); err == nil {
		t.Fatal("other authority accepted")
	}
	if _, err = sa.Apply(ctx, kernel.ApplyRequest{ActorID: "executor-a", PlanID: pa.ID, PlanHash: pa.Hash}); err != nil {
		t.Fatal(err)
	}
	if _, err = sb.Apply(ctx, kernel.ApplyRequest{ActorID: "executor-b", PlanID: pb.ID, PlanHash: pb.Hash}); err != nil {
		t.Fatal(err)
	}
	ta, err := a.OpenTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer ta.Rollback()
	tb, err := b.OpenTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tb.Rollback()
	na, err := ta.GetNode(ctx, "same-id", 1)
	if err != nil {
		t.Fatal(err)
	}
	nb, err := tb.GetNode(ctx, "same-id", 1)
	if err != nil {
		t.Fatal(err)
	}
	if na.Title != "Ledger A" || nb.Title != "Ledger B" {
		t.Fatalf("histories mixed: %#v %#v", na, nb)
	}
	if _, err = dbA.Exec(`UPDATE nodes SET title='corrupt' WHERE node_id='same-id'`); err != nil {
		t.Fatal(err)
	}
	next := plan(sb, "second node")
	// Duplicate ID fails, but isolation must not reject because of A's corruption.
	if _, err = sb.Apply(ctx, kernel.ApplyRequest{ActorID: "executor-b", PlanID: next.ID, PlanHash: next.Hash}); err == nil || strings.Contains(err.Error(), "projection integrity") {
		t.Fatalf("independent store affected: %v", err)
	}
}

func fixtureToken(t *testing.T, p auth.Principal, key []byte) string {
	t.Helper()
	b, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	body := base64.RawURLEncoding.EncodeToString(b)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestDurableApprovalAndAuthenticatedExecutionAcrossLedgers(t *testing.T) {
	_, peopleDSN := database(t)
	_, decisionDSN := database(t)
	targetDB, targetDSN := database(t)
	people, err := store.NewPostgresStore(peopleDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer people.Close()
	decisions, err := store.NewPostgresStore(decisionDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer decisions.Close()
	target, err := store.NewPostgresStore(targetDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	bootstrap := func(st *store.PostgresStore) kernel.Service {
		return kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil })
	}
	write := func(s kernel.Service, intent domain.Intent) *domain.Operation {
		t.Helper()
		p, e := s.Plan(ctx, kernel.PlanRequest{ActorID: "bootstrap", Intents: []domain.Intent{intent}})
		if e != nil {
			t.Fatal(e)
		}
		op, e := s.Apply(ctx, kernel.ApplyRequest{ActorID: "bootstrap", PlanID: p.ID, PlanHash: p.Hash})
		if e != nil {
			t.Fatal(e)
		}
		return op
	}
	ps, ds := bootstrap(people), bootstrap(decisions)
	person := func(kind, status string) domain.Intent {
		return domain.Intent{Kind: kind, Payload: map[string]interface{}{"node_id": "person:executor", "title": "Executor", "meta": map[string]interface{}{"kind": "participant", "status": status, "authority_version": "v1", "permission": "execute"}}}
	}
	write(ps, person(domain.IntentCreateNode, "active"))
	sources := gardengate.LedgerSources{People: people, Decisions: decisions, Now: func() time.Time { return now }}
	gate := gardengate.PrincipalGate{Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: func() time.Time { return now }}, Tenant: "tenant:test"}
	svc := kernel.NewService(target, planner.NewPlanner(target, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize)
	p, err := svc.Plan(ctx, kernel.PlanRequest{ActorID: "person:proposer", Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "target:1", "title": "Authorised change"}}}})
	if err != nil {
		t.Fatal(err)
	}
	request := kernel.ApplyRequest{ActorID: "person:executor", PlanID: p.ID, PlanHash: p.Hash, ResolutionID: "decision:approval"}
	key := []byte("0123456789abcdef0123456789abcdef")
	v := auth.Verifier{Key: key, Issuer: "test-issuer", Audience: "garden", Now: func() time.Time { return now }}
	principal := auth.Principal{Subject: "service:test", Participant: "person:executor", Tenant: "tenant:test", Issuer: "test-issuer", Audience: "garden", Scopes: []string{"ledger.apply"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	signed := fixtureToken(t, principal, key)
	authed, e := v.Authenticate(ctx, signed, "ledger.apply")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = svc.Apply(authed, request); e == nil {
		t.Fatal("apply without durable approval")
	}
	approval := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "decision:approval", "title": "Approved plan", "meta": map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_id": p.ID, "plan_hash": p.Hash, "approver": "person:approver", "executor": "person:executor", "authority_version": "v1", "expires_at": now.Add(time.Minute).Format(time.RFC3339Nano)}}}
	approvalOp := write(ds, approval)
	if e = decisions.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e = svc.Apply(authed, request); e == nil {
		t.Fatal("unavailable Decision Ledger allowed execution")
	}
	var beforeRecovery int
	if e = targetDB.QueryRow("SELECT count(*) FROM operations").Scan(&beforeRecovery); e != nil || beforeRecovery != 0 {
		t.Fatalf("outage changed target: %d %v", beforeRecovery, e)
	}
	decisions, e = store.NewPostgresStore(decisionDSN)
	if e != nil {
		t.Fatal(e)
	}
	defer decisions.Close()
	ds = bootstrap(decisions)
	sources.Decisions = decisions
	gate.Gate.Approvals = sources
	gate.Gate.Authority = sources
	svc = kernel.NewService(target, planner.NewPlanner(target, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize)
	if _, e = svc.Apply(ctx, request); e == nil {
		t.Fatal("unauthenticated apply allowed")
	}
	readOnly := principal
	readOnly.Scopes = []string{"ledger.read"}
	readCtx, e := v.Authenticate(ctx, fixtureToken(t, readOnly, key), "ledger.read")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = svc.Apply(readCtx, request); e == nil {
		t.Fatal("read-only principal applied change")
	}

	spoof := request
	spoof.ActorID = "person:other"
	if _, e = svc.Apply(authed, spoof); e == nil {
		t.Fatal("actor spoof accepted")
	}
	if _, e = v.Authenticate(ctx, signed+"tamper", "ledger.apply"); e == nil {
		t.Fatal("forged credential accepted")
	}
	write(ps, person(domain.IntentAmendNode, "suspended"))
	if _, e = svc.Apply(authed, request); e == nil {
		t.Fatal("revoked authority accepted")
	}
	write(ps, person(domain.IntentAmendNode, "active"))
	var outcome *domain.Operation
	result := coordination.ApplyAndObserve(authed, svc, request, func(_ context.Context, effect *domain.Operation) error {
		tx, e := target.OpenTx(ctx)
		if e != nil {
			return e
		}
		defer tx.Rollback()
		actual, e := tx.GetNode(ctx, "target:1", effect.Seq)
		if e != nil {
			return e
		}
		if actual.Title != "Authorised change" {
			return fmt.Errorf("observed state mismatch")
		}
		outcome = write(ds, domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "decision:outcome", "title": "Observed outcome", "meta": map[string]interface{}{"kind": "observed-outcome", "plan_id": p.ID, "effect_operation": effect.ID, "approval_id": "decision:approval"}}})
		return nil
	})
	if result.Err != nil || result.EffectStatus != "confirmed" || result.ObservationStatus != "recorded" {
		t.Fatalf("coordination: %#v", result)
	}
	write(ps, person(domain.IntentAmendNode, "suspended"))
	if _, e = svc.Apply(authed, request); e == nil {
		t.Fatal("revoked participant received retry receipt")
	}
	write(ps, person(domain.IntentAmendNode, "active"))
	var count int
	if e = targetDB.QueryRow("SELECT count(*) FROM operations").Scan(&count); e != nil || count != 1 {
		t.Fatalf("target operations %d: %v", count, e)
	}

	if approvalOp.Seq >= outcome.Seq || approvalOp.ID == outcome.ID {
		t.Fatal("approval and observation not distinct ordered facts")
	}
	tx, e := decisions.OpenTx(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.GetNode(ctx, "decision:outcome", approvalOp.Seq); e == nil {
		t.Fatal("outcome existed before execution")
	}
	tx.Rollback()
	second, e := svc.Plan(ctx, kernel.PlanRequest{ActorID: "person:proposer", Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "target:partial", "title": "Partial outcome"}}}})
	if e != nil {
		t.Fatal(e)
	}
	write(ds, domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "decision:second", "title": "Approved second plan", "meta": map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_id": second.ID, "plan_hash": second.Hash, "approver": "person:approver", "executor": "person:executor", "authority_version": "v1", "expires_at": now.Add(time.Minute).Format(time.RFC3339Nano)}}})
	partial := coordination.ApplyAndObserve(authed, svc, kernel.ApplyRequest{ActorID: "person:executor", PlanID: second.ID, PlanHash: second.Hash, ResolutionID: "decision:second"}, func(context.Context, *domain.Operation) error { return fmt.Errorf("observation ledger unavailable") })
	if partial.EffectStatus != "confirmed" || partial.ObservationStatus != "unresolved" || partial.Err == nil {
		t.Fatalf("partial outcome incorrectly reported: %#v", partial)
	}
	if e = targetDB.QueryRow("SELECT count(*) FROM operations").Scan(&count); e != nil || count != 2 {
		t.Fatalf("partial effect lost or duplicated: %d %v", count, e)
	}
}

func TestTypeScriptRegistryAndRuntimeAgainstAuthenticatedPostgresService(t *testing.T) {
	_, pd := database(t)
	_, dd := database(t)
	tdb, td := database(t)
	productDB, productDSN := database(t)
	_, rd := database(t)
	open := func(d string) *store.PostgresStore {
		t.Helper()
		s, e := store.NewPostgresStore(d)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	people, decisions, target, product := open(pd), open(dd), open(td), open(productDSN)
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	key := []byte("0123456789abcdef0123456789abcdef")
	verifier := auth.Verifier{Key: key, Issuer: "test-issuer", Audience: "garden", Now: func() time.Time { return now }}
	principal := auth.Principal{Subject: "service:test", Participant: "person:executor", Tenant: "tenant.test", Issuer: "test-issuer", Audience: "garden", Scopes: []string{"garden.genesis", "people.grant", "decision.approve", "ledger.apply", "ledger.read:target", "ledger.read:people", "ledger.read:decision", "ledger.read:product", "ledger.plan"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	verified, e := verifier.Authenticate(ctx, fixtureToken(t, principal, key), "garden.genesis")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = genesis.Establish(verified, people, genesis.Spec{TenantID: "tenant.test", LedgerID: "people", OwnerID: principal.Participant, AuthorityUntil: now.Add(time.Hour)}, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	for _, g := range []governance.Grant{{ID: "grant:approve", Subject: principal.Participant, Permission: "approve", TargetLedger: "target", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(30 * time.Minute)}, {ID: "grant:execute", Subject: principal.Participant, Permission: "execute", TargetLedger: "target", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(30 * time.Minute)}} {
		if _, e = governance.CreateGrant(verified, people, "tenant.test", g, func() time.Time { return now }); e != nil {
			t.Fatal(e)
		}
	}
	sources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: "target", Now: func() time.Time { return now }}
	gate := gardengate.PrincipalGate{Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: func() time.Time { return now }}, Tenant: "tenant.test"}
	svc := kernel.NewService(target, planner.NewPlanner(target, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize)
	p, e := svc.Plan(verified, kernel.PlanRequest{ActorID: principal.Participant, Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "target:http", "title": "Approved HTTP change"}}}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = governance.Approve(verified, people, decisions, "tenant.test", "grant:approve", "target", "decision:approval", p.ID, p.Hash, principal.Participant, "grant:execute", now.Add(time.Minute), func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}

	scopedService := func(st *store.PostgresStore, id string) kernel.Service {
		scopedSources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: id, Now: func() time.Time { return now }}
		scopedGate := gardengate.PrincipalGate{Gate: gardengate.Gate{Approvals: scopedSources, Authority: scopedSources, Now: func() time.Time { return now }}, Tenant: "tenant.test"}
		return kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), scopedGate.Authorize)
	}
	backend := api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{
		"target":   {Service: svc, Store: target, Tenant: "tenant.test"},
		"people":   {Service: scopedService(people, "people"), Store: people, Tenant: "tenant.test"},
		"decision": {Service: scopedService(decisions, "decision"), Store: decisions, Tenant: "tenant.test"},
		"product":  {Service: scopedService(product, "product"), Store: product, Tenant: "tenant.test"},
	}}
	var drop atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/ledgers/target/apply" && drop.CompareAndSwap(true, false) {
			recorded := httptest.NewRecorder()
			backend.ServeHTTP(recorded, r)
			if recorded.Code == http.StatusOK {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					conn.Close()
				}
				return
			}
			w.WriteHeader(recorded.Code)
			w.Write(recorded.Body.Bytes())
			return
		}
		backend.ServeHTTP(w, r)
	}))
	defer server.Close()
	denied, e := http.Get(server.URL + "/v1/ledgers/target/node?id=target:http")
	if e != nil {
		t.Fatal(e)
	}
	denied.Body.Close()
	if denied.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing auth: %d", denied.StatusCode)
	}
	cross := principal
	cross.Tenant = "other.tenant"
	rq, e := http.NewRequest(http.MethodGet, server.URL+"/v1/ledgers/target/node?id=target:http", nil)
	if e != nil {
		t.Fatal(e)
	}
	rq.Header.Set("Authorization", "Bearer "+fixtureToken(t, cross, key))
	denied, e = http.DefaultClient.Do(rq)
	if e != nil {
		t.Fatal(e)
	}
	denied.Body.Close()
	if denied.StatusCode != http.StatusForbidden {
		t.Fatalf("tenant isolation: %d", denied.StatusCode)
	}
	wrongScope := principal
	wrongScope.Scopes = []string{"ledger.read:people"}
	rq, e = http.NewRequest(http.MethodGet, server.URL+"/v1/ledgers/target/node?id=target:http", nil)
	if e != nil {
		t.Fatal(e)
	}
	rq.Header.Set("Authorization", "Bearer "+fixtureToken(t, wrongScope, key))
	denied, e = http.DefaultClient.Do(rq)
	if e != nil {
		t.Fatal(e)
	}
	denied.Body.Close()
	if denied.StatusCode != http.StatusForbidden {
		t.Fatalf("Ledger read scope: %d", denied.StatusCode)
	}
	limited := principal
	limited.Scopes = []string{"ledger.read:target", "ledger.read:decision"}
	cmd := exec.Command("npm", "test", "--", "--run", "src/core/ledgers/postgres-live.test.ts")
	cmd.Dir = "../../components/registry"
	cmd.Env = append(os.Environ(), "GA_TEST_API="+server.URL, "GA_TEST_TOKEN="+fixtureToken(t, principal, key), "GA_RUNTIME_DB="+rd, "GA_PLAN_ID="+p.ID, "GA_PLAN_HASH="+p.Hash, "GA_LIMITED_TOKEN="+fixtureToken(t, limited, key))
	output, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("TypeScript integration failed: %v\n%s", e, output)
	}
	var count int
	if e = productDB.QueryRow("SELECT count(*) FROM operations").Scan(&count); e != nil || count != 0 {
		t.Fatalf("Product planning unexpectedly changed authoritative history: %d: %v", count, e)
	}
	if e = tdb.QueryRow("SELECT count(*) FROM operations").Scan(&count); e != nil || count != 1 {
		t.Fatalf("target history %d: %v", count, e)
	}
	recovery, e := svc.Plan(ctx, kernel.PlanRequest{ActorID: "person:proposer", Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "target:recovery", "title": "Recovery"}}}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = governance.Approve(verified, people, decisions, "tenant.test", "grant:approve", "target", "decision:recovery", recovery.ID, recovery.Hash, principal.Participant, "grant:execute", now.Add(time.Minute), func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	for _, phase := range []string{"dispatch", "recover"} {
		if phase == "dispatch" {
			drop.Store(true)
		}
		worker := exec.Command("npm", "test", "--", "--run", "src/core/ledgers/recovery-live.test.ts")
		worker.Dir = "../../components/registry"
		worker.Env = append(os.Environ(), "GA_TEST_API="+server.URL, "GA_TEST_TOKEN="+fixtureToken(t, principal, key), "GA_RUNTIME_DB="+rd, "GA_PLAN_ID="+recovery.ID, "GA_PLAN_HASH="+recovery.Hash, "GA_RECOVERY_PHASE="+phase)
		output, e := worker.CombinedOutput()
		if e != nil {
			t.Fatalf("recovery %s: %v\n%s", phase, e, output)
		}
	}
	if e = tdb.QueryRow("SELECT count(*) FROM operations").Scan(&count); e != nil || count != 2 {
		t.Fatalf("recovery duplicated or lost effect %d: %v", count, e)
	}
}

func TestGenesisIsOneTimeAndBoundToAuthenticatedOwner(t *testing.T) {
	db, dsn := database(t)
	st, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	key := []byte("0123456789abcdef0123456789abcdef")
	v := auth.Verifier{Key: key, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}
	p := auth.Principal{Subject: "bootstrap-service", Participant: "owner:one", Tenant: "tenant:one", Issuer: "issuer", Audience: "garden", Scopes: []string{"garden.genesis"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	verified, e := v.Authenticate(ctx, fixtureToken(t, p, key), "garden.genesis")
	if e != nil {
		t.Fatal(e)
	}
	spec := genesis.Spec{TenantID: "tenant:one", LedgerID: "people", OwnerID: "owner:one", AuthorityUntil: now.Add(time.Hour)}
	if _, e = genesis.Establish(ctx, st, spec, func() time.Time { return now }); e == nil {
		t.Fatal("unauthenticated genesis accepted")
	}
	ticks := 0
	expiresDuringGenesis := func() time.Time {
		ticks++
		if ticks == 1 {
			return now
		}
		return now.Add(2 * time.Hour)
	}
	if _, e = genesis.Establish(verified, st, spec, expiresDuringGenesis); e == nil {
		t.Fatal("expired principal established genesis")
	}
	wrong := spec
	wrong.OwnerID = "owner:other"
	if _, e = genesis.Establish(verified, st, wrong, func() time.Time { return now }); e == nil {
		t.Fatal("different owner accepted")
	}
	op, e := genesis.Establish(verified, st, spec, func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	if _, e = genesis.Establish(verified, st, spec, func() time.Time { return now }); e == nil {
		t.Fatal("genesis repeat accepted")
	}
	var owner, opID string
	if e = db.QueryRow(`SELECT owner_id,genesis_operation_id FROM garden_genesis`).Scan(&owner, &opID); e != nil {
		t.Fatal(e)
	}
	if owner != spec.OwnerID || opID != op.ID {
		t.Fatal("genesis provenance missing")
	}
	var count int
	if e = db.QueryRow(`SELECT count(*) FROM operations`).Scan(&count); e != nil || count != 1 {
		t.Fatalf("genesis append count: %d %v", count, e)
	}
}

func TestIndependentLedgerProcessRestartReturnsOriginalReceipt(t *testing.T) {
	_, pd := database(t)
	_, dd := database(t)
	targetDB, td := database(t)
	open := func(d string) *store.PostgresStore {
		t.Helper()
		s, e := store.NewPostgresStore(d)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	people, decisions, target := open(pd), open(dd), open(td)
	ctx := context.Background()
	now := time.Now().UTC()
	key := []byte("0123456789abcdef0123456789abcdef")
	principal := auth.Principal{Subject: "test-service", Participant: "person:executor", Tenant: "tenant.test", Issuer: "test-issuer", Audience: "garden", Scopes: []string{"garden.genesis", "people.grant", "decision.approve", "ledger.apply"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	token := fixtureToken(t, principal, key)
	verifier := auth.Verifier{Key: key, Issuer: "test-issuer", Audience: "garden", Now: func() time.Time { return now }}
	verified, e := verifier.Authenticate(ctx, token, "garden.genesis")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = genesis.Establish(verified, people, genesis.Spec{TenantID: "tenant.test", LedgerID: "people", OwnerID: principal.Participant, AuthorityUntil: now.Add(time.Hour)}, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	for _, g := range []governance.Grant{{ID: "grant:approve", Subject: principal.Participant, Permission: "approve", TargetLedger: "target", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(30 * time.Minute)}, {ID: "grant:execute", Subject: principal.Participant, Permission: "execute", TargetLedger: "target", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(30 * time.Minute)}} {
		if _, e = governance.CreateGrant(verified, people, "tenant.test", g, func() time.Time { return now }); e != nil {
			t.Fatal(e)
		}
	}
	direct := kernel.NewService(target, planner.NewPlanner(target, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), nil)
	p, e := direct.Plan(verified, kernel.PlanRequest{ActorID: principal.Participant, Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "target:restart", "title": "Restart proof"}}}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = governance.Approve(verified, people, decisions, "tenant.test", "grant:approve", "target", "decision:restart", p.ID, p.Hash, principal.Participant, "grant:execute", now.Add(5*time.Minute), func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}

	bin := filepath.Join(t.TempDir(), "garden-ledger")
	build := exec.Command("go", "build", "-o", bin, "./cmd/garden-ledger")
	build.Dir = "../.."
	if output, e := build.CombinedOutput(); e != nil {
		t.Fatalf("build process: %v %s", e, output)
	}
	start := func() (*exec.Cmd, string) {
		t.Helper()
		c := exec.Command(bin)
		c.Env = append(os.Environ(), "GARDEN_TARGET_DSN="+td, "GARDEN_PEOPLE_DSN="+pd, "GARDEN_DECISION_DSN="+dd, "GARDEN_TENANT=tenant.test", "GARDEN_LEDGER_ID=target", "GARDEN_ISSUER=test-issuer", "GARDEN_AUDIENCE=garden", "GARDEN_AUTH_KEY_BASE64="+base64.StdEncoding.EncodeToString(key), "GARDEN_BIND=127.0.0.1:0")
		pipe, e := c.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		var stderr bytes.Buffer
		c.Stderr = &stderr
		if e = c.Start(); e != nil {
			t.Fatal(e)
		}
		line, e := bufio.NewReader(pipe).ReadString('\n')
		if e != nil {
			c.Wait()
			t.Fatalf("process startup: %v %s", e, stderr.String())
		}
		address := strings.TrimSpace(strings.TrimPrefix(line, "listening "))
		return c, "http://" + address
	}
	stop := func(c *exec.Cmd) {
		t.Helper()
		if e := c.Process.Signal(syscall.SIGTERM); e != nil {
			t.Fatal(e)
		}
		if e := c.Wait(); e != nil {
			t.Fatalf("shutdown: %v", e)
		}
	}
	call := func(base string) domain.Operation {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"plan_id": p.ID, "plan_hash": p.Hash, "approval_id": "decision:restart"})
		r, e := http.NewRequest(http.MethodPost, base+"/v1/ledgers/target/apply", bytes.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		response, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("apply status %d", response.StatusCode)
		}
		var op domain.Operation
		if e = json.NewDecoder(response.Body).Decode(&op); e != nil {
			t.Fatal(e)
		}
		return op
	}
	firstProcess, firstURL := start()
	first := call(firstURL)
	stop(firstProcess)
	secondProcess, secondURL := start()
	second := call(secondURL)
	stop(secondProcess)
	if first.ID == "" || first.ID != second.ID || first.Seq != second.Seq {
		t.Fatalf("retry changed receipt: %#v %#v", first, second)
	}
	var count int
	if e = targetDB.QueryRow("SELECT count(*) FROM operations").Scan(&count); e != nil || count != 1 {
		t.Fatalf("history after restart %d: %v", count, e)
	}
}

func TestRecordedTimeRejectsAmbiguousOrUnorderedHistory(t *testing.T) {
	db, dsn := database(t)
	st, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	seq := int64(0)
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if _, err = st.ResolveAsOf(ctx, domain.AsOf{Seq: &seq, Time: &at}); err == nil {
		t.Fatal("ambiguous temporal selectors accepted")
	}
	negative := int64(-1)
	if _, err = st.ResolveAsOf(ctx, domain.AsOf{Seq: &negative}); err == nil {
		t.Fatal("negative position accepted")
	}
	for i, recorded := range []time.Time{at, at.Add(-time.Second)} {
		_, err = db.Exec(`INSERT INTO operations(seq,op_id,occurred_at,recorded_at,actor_id,capabilities,plan_id,plan_hash,class,changes_json) VALUES($1,$2,$3,$4,$5,'[]',$6,$7,1,'[]')`, i+1, fmt.Sprintf("op:%d", i), at, recorded, "actor", fmt.Sprintf("plan:%d", i), "hash")
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err = st.ResolveAsOf(ctx, domain.AsOf{Time: &at}); err == nil {
		t.Fatal("unordered recorded timestamps were silently treated as a position")
	}
}

// No allow-all authorizer is used to create the genesis, grants, approval, or effect.
func TestBoundedGenesisAuthorityToApprovedEffect(t *testing.T) {
	pdb, pd := database(t)
	_, dd := database(t)
	tdb, td := database(t)
	open := func(d string) *store.PostgresStore {
		t.Helper()
		st, e := store.NewPostgresStore(d)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { st.Close() })
		return st
	}
	people, decisions, target := open(pd), open(dd), open(td)
	ctx := context.Background()
	now := time.Now().UTC()
	key := []byte("0123456789abcdef0123456789abcdef")
	v := auth.Verifier{Key: key, Issuer: "test-issuer", Audience: "garden", Now: func() time.Time { return now }}
	owner := auth.Principal{Subject: "owner-service", Participant: "owner:one", Tenant: "tenant.test", Issuer: "test-issuer", Audience: "garden", Scopes: []string{"garden.genesis", "people.grant", "decision.approve", "decision.observe", "ledger.apply"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	verified, e := v.Authenticate(ctx, fixtureToken(t, owner, key), "garden.genesis")
	if e != nil {
		t.Fatal(e)
	}
	_, e = genesis.Establish(verified, people, genesis.Spec{TenantID: "tenant.test", LedgerID: "people", OwnerID: owner.Participant, AuthorityUntil: now.Add(2 * time.Hour)}, func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	ticks := 0
	clockAcrossExpiry := func() time.Time {
		ticks++
		if ticks == 1 {
			return now
		}
		return now.Add(2 * time.Hour)
	}
	if _, e = governance.CreateGrant(verified, people, "tenant.test", governance.Grant{ID: "grant:expired-at-effect", Subject: owner.Participant, Permission: "execute", TargetLedger: "target", EffectiveFrom: now, EffectiveUntil: now.Add(30 * time.Minute)}, clockAcrossExpiry); e == nil {
		t.Fatal("expired founding authority allowed effect")
	}
	grant := func(id, perm string, from, until time.Time) {
		t.Helper()
		_, e := governance.CreateGrant(verified, people, "tenant.test", governance.Grant{ID: id, Subject: owner.Participant, Permission: perm, TargetLedger: "target", EffectiveFrom: from, EffectiveUntil: until}, func() time.Time { return now })
		if e != nil {
			t.Fatal(e)
		}
	}
	grant("grant:approve", "approve", now.Add(-time.Minute), now.Add(time.Hour))
	grant("grant:execute", "execute", now.Add(-time.Minute), now.Add(time.Hour))
	grant("grant:future", "execute", now.Add(time.Minute), now.Add(time.Hour))
	grant("grant:observe", "observe", now.Add(-time.Minute), now.Add(time.Hour))
	active, e := governance.CheckGrant(verified, people, "grant:future", owner.Participant, "execute", "target", now)
	if e != nil || active {
		t.Fatalf("future authority prematurely active: %v %v", active, e)
	}
	if _, e = governance.CreateGrant(verified, people, "tenant.test", governance.Grant{ID: "grant:unbounded", Subject: owner.Participant, Permission: "execute", TargetLedger: "target", EffectiveFrom: now, EffectiveUntil: now.Add(3 * time.Hour)}, func() time.Time { return now }); e == nil {
		t.Fatal("grant exceeded founding authority")
	}
	sources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: "target", Now: func() time.Time { return now }}
	gate := gardengate.PrincipalGate{Tenant: "tenant.test", Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: func() time.Time { return now }}}
	svc := kernel.NewService(target, planner.NewPlanner(target, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize)
	p, e := svc.Plan(verified, kernel.PlanRequest{ActorID: owner.Participant, Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "target:one", "title": "Governed"}}}})
	if e != nil {
		t.Fatal(e)
	}
	request := kernel.ApplyRequest{ActorID: owner.Participant, PlanID: p.ID, PlanHash: p.Hash, ResolutionID: "approval:one"}
	if _, e = svc.Apply(verified, request); e == nil {
		t.Fatal("execution without durable approval")
	}
	if _, e = governance.Approve(verified, people, decisions, "tenant.test", "grant:execute", "target", "approval:bad", p.ID, p.Hash, owner.Participant, "grant:execute", now.Add(time.Minute), func() time.Time { return now }); e == nil {
		t.Fatal("execution authority approved decision")
	}
	if _, e = governance.ApproveWithPolicy(verified, people, decisions, "tenant.test", "grant:approve", "target", "approval:separate", p.ID, p.Hash, owner.Participant, "grant:execute", now.Add(time.Minute), governance.ApprovalPolicy{RequireDistinctApproverExecutor: true}, func() time.Time { return now }); e == nil {
		t.Fatal("separation-of-duties policy ignored")
	}
	approval, e := governance.Approve(verified, people, decisions, "tenant.test", "grant:approve", "target", "approval:one", p.ID, p.Hash, owner.Participant, "grant:execute", now.Add(time.Minute), func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	effect, e := svc.Apply(verified, request)
	if e != nil {
		t.Fatal(e)
	}
	if effect.ActorID != owner.Participant || approval.Seq != 1 {
		t.Fatal("missing execution or approval provenance")
	}
	if _, e = governance.Observe(verified, people, decisions, target, "tenant.test", "grant:observe", "target", "observation:fake", p.ID, p.Hash, "fake", func() time.Time { return now }); e == nil {
		t.Fatal("fabricated effect observation accepted")
	}
	observation, e := governance.Observe(verified, people, decisions, target, "tenant.test", "grant:observe", "target", "observation:one", p.ID, p.Hash, effect.ID, func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	if observation.Seq <= approval.Seq || observation.ID == approval.ID {
		t.Fatal("observation was not a separate Decision fact")
	}

	if active, e = governance.CheckGrant(verified, people, "grant:future", owner.Participant, "execute", "target", now.Add(2*time.Minute)); e != nil || !active {
		t.Fatalf("future authority not active at effective time: %v %v", active, e)
	}
	if active, e = governance.CheckGrant(verified, people, "grant:future", owner.Participant, "execute", "other", now.Add(2*time.Minute)); e != nil || active {
		t.Fatalf("grant crossed Ledger scope: %v %v", active, e)
	}
	second, e := svc.Plan(verified, kernel.PlanRequest{ActorID: owner.Participant, Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "target:two", "title": "Second"}}}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = governance.Approve(verified, people, decisions, "tenant.test", "grant:approve", "target", "approval:two", second.ID, second.Hash, owner.Participant, "grant:execute", now.Add(time.Minute), func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	if _, e = governance.RevokeGrant(verified, people, "tenant.test", "grant:approve", func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	if _, e = svc.Apply(verified, kernel.ApplyRequest{ActorID: owner.Participant, PlanID: second.ID, PlanHash: second.Hash, ResolutionID: "approval:two"}); e == nil {
		t.Fatal("revoked approver authority permitted execution")
	}
	if _, e = governance.RevokeGrant(verified, people, "tenant.test", "grant:execute", func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	if _, e = svc.Apply(verified, request); e == nil {
		t.Fatal("revoked authority received receipt")
	}
	tx, e := people.OpenTx(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	before, e := tx.GetNode(ctx, "grant:execute", 3)
	if e != nil || before.Meta["status"] != "active" {
		t.Fatalf("grant history lost: %#v %v", before, e)
	}
	var n int
	if e = tdb.QueryRow(`SELECT count(*) FROM operations`).Scan(&n); e != nil || n != 1 {
		t.Fatalf("target count %d: %v", n, e)
	}
	if e = pdb.QueryRow(`SELECT count(*) FROM garden_genesis`).Scan(&n); e != nil || n != 1 {
		t.Fatalf("genesis count %d: %v", n, e)
	}
}

func TestScopedContinuingGovernanceSurvivesFoundingExpiry(t *testing.T) {
	_, dsn := database(t)
	people, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer people.Close()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	key := []byte("0123456789abcdef0123456789abcdef")
	principal := func(id string, at time.Time, scopes []string) context.Context {
		t.Helper()
		v := auth.Verifier{Key: key, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return at }}
		p := auth.Principal{Subject: "service:" + id, Participant: id, Tenant: "tenant.test", Issuer: "issuer", Audience: "garden", Scopes: scopes, IssuedAt: at.Add(-time.Minute).Unix(), ExpiresAt: at.Add(time.Hour).Unix()}
		c, e := v.Authenticate(ctx, fixtureToken(t, p, key), scopes[0])
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	founder := principal("founder", now, []string{"garden.genesis", "people.grant"})
	if _, err = genesis.Establish(founder, people, genesis.Spec{TenantID: "tenant.test", LedgerID: "people", OwnerID: "founder", AuthorityUntil: now.Add(time.Hour)}, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	root := governance.Grant{ID: "manage:one", Subject: "manager:one", Permission: "manage", TargetLedger: "target", EffectiveFrom: now, EffectiveUntil: now.Add(4 * time.Hour)}
	if _, err = governance.CreateGrant(founder, people, "tenant.test", root, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	later := now.Add(2 * time.Hour)
	manager := principal("manager:one", later, []string{"people.grant"})
	if _, err = governance.CreateGrant(founder, people, "tenant.test", governance.Grant{ID: "late", Subject: "founder", Permission: "execute", TargetLedger: "target", EffectiveFrom: later, EffectiveUntil: later.Add(time.Minute)}, func() time.Time { return later }); err == nil {
		t.Fatal("founder acted after expiry")
	}
	successor := governance.Grant{ID: "manage:two", Subject: "manager:two", Permission: "manage", TargetLedger: "target", EffectiveFrom: later, EffectiveUntil: later.Add(5 * time.Hour)}
	if _, err = governance.ManageGrant(manager, people, "tenant.test", "manage:one", "create", successor, func() time.Time { return later }); err != nil {
		t.Fatal(err)
	}
	wrong := successor
	wrong.ID = "other"
	wrong.TargetLedger = "other"
	if _, err = governance.ManageGrant(manager, people, "tenant.test", "manage:one", "create", wrong, func() time.Time { return later }); err == nil {
		t.Fatal("manager crossed Ledger scope")
	}
	bad := successor
	bad.ID = "wildcard"
	bad.Permission = "*"
	if _, err = governance.ManageGrant(manager, people, "tenant.test", "manage:one", "create", bad, func() time.Time { return later }); err == nil {
		t.Fatal("unbounded privilege accepted")
	}
	next := principal("manager:two", later, []string{"people.grant"})
	if _, err = governance.ManageGrant(next, people, "tenant.test", "manage:two", "revoke", governance.Grant{ID: "manage:one", TargetLedger: "target"}, func() time.Time { return later }); err != nil {
		t.Fatal(err)
	}
	if ok, e := governance.CheckGrant(ctx, people, "manage:one", "manager:one", "manage", "target", later); e != nil || ok {
		t.Fatalf("revoked manager still active: %v %v", ok, e)
	}
	after := now.Add(5 * time.Hour)
	nextLater := principal("manager:two", after, []string{"people.grant"})
	child := governance.Grant{ID: "execute:one", Subject: "operator", Permission: "execute", TargetLedger: "target", EffectiveFrom: after, EffectiveUntil: after.Add(time.Hour)}
	if _, err = governance.ManageGrant(nextLater, people, "tenant.test", "manage:two", "create", child, func() time.Time { return after }); err != nil {
		t.Fatal(err)
	}
	amendment := governance.Grant{ID: "execute:one", TargetLedger: "target", EffectiveFrom: after, EffectiveUntil: after.Add(2 * time.Hour)}
	if _, err = governance.ManageGrant(nextLater, people, "tenant.test", "manage:two", "amend", amendment, func() time.Time { return after }); err != nil {
		t.Fatal(err)
	}
	if ok, e := governance.CheckGrant(ctx, people, "execute:one", "operator", "execute", "target", after.Add(90*time.Minute)); e != nil || !ok {
		t.Fatalf("amendment not active: %v %v", ok, e)
	}
}

func TestGenesisPolicyControlsSeparationOfDuties(t *testing.T) {
	pdb, pd := database(t)
	_, dd := database(t)
	people, err := store.NewPostgresStore(pd)
	if err != nil {
		t.Fatal(err)
	}
	defer people.Close()
	decisions, err := store.NewPostgresStore(dd)
	if err != nil {
		t.Fatal(err)
	}
	defer decisions.Close()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	key := []byte("0123456789abcdef0123456789abcdef")
	v := auth.Verifier{Key: key, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}
	p := auth.Principal{Subject: "service", Participant: "founder", Tenant: "tenant.test", Issuer: "issuer", Audience: "garden", Scopes: []string{"garden.genesis", "people.grant", "decision.approve"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	verified, err := v.Authenticate(ctx, fixtureToken(t, p, key), "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	spec := genesis.Spec{TenantID: "tenant.test", LedgerID: "people", OwnerID: "founder", AuthorityUntil: now.Add(time.Hour), RequireDistinctApproverExecutor: true}
	if _, err = genesis.Establish(verified, people, spec, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	g := governance.Grant{ID: "grant:approve", Subject: "founder", Permission: "approve", TargetLedger: "target", EffectiveFrom: now, EffectiveUntil: now.Add(30 * time.Minute)}
	if _, err = governance.CreateGrant(verified, people, "tenant.test", g, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	if _, err = governance.Approve(verified, people, decisions, "tenant.test", g.ID, "target", "decision:same", "plan:one", "hash", "founder", "grant:exec", now.Add(time.Minute), func() time.Time { return now }); err == nil {
		t.Fatal("separation-of-duties policy bypassed")
	}
	if _, err = pdb.Exec(`UPDATE nodes SET meta_json=jsonb_set(meta_json,'{require_distinct_approver_executor}','false') WHERE node_id='founder'`); err != nil {
		t.Fatal(err)
	}
	pol, err := governance.ReadPolicy(ctx, people)
	if err != nil || !pol.RequireDistinctApproverExecutor {
		t.Fatal("policy followed corrupt projection")
	}
	if _, err = governance.Approve(verified, people, decisions, "tenant.test", g.ID, "target", "decision:distinct", "plan:one", "hash", "other", "grant:exec", now.Add(time.Minute), func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
}

func TestGrantSeparatesRecordedKnowledgeFromEffectiveTime(t *testing.T) {
	_, dsn := database(t)
	people, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer people.Close()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	key := []byte("0123456789abcdef0123456789abcdef")
	v := auth.Verifier{Key: key, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}
	p := auth.Principal{Subject: "service", Participant: "founder", Tenant: "tenant.test", Issuer: "issuer", Audience: "garden", Scopes: []string{"garden.genesis", "people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(3 * time.Hour).Unix()}
	owner, err := v.Authenticate(ctx, fixtureToken(t, p, key), "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = genesis.Establish(owner, people, genesis.Spec{TenantID: "tenant.test", LedgerID: "people", OwnerID: "founder", AuthorityUntil: now.Add(2 * time.Hour)}, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	grant := governance.Grant{ID: "grant:temporal", Subject: "operator", Permission: "execute", TargetLedger: "target", EffectiveFrom: now.Add(10 * time.Minute), EffectiveUntil: now.Add(time.Hour)}
	created, err := governance.CreateGrant(owner, people, "tenant.test", grant, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	check := func(pos int64, at time.Time, want bool) {
		t.Helper()
		got, e := governance.CheckGrantAt(ctx, people, grant.ID, "operator", "execute", "target", pos, at)
		if e != nil || got != want {
			t.Fatalf("position %d at %s: %v %v", pos, at, got, e)
		}
	}
	check(created.Seq, now, false)
	check(created.Seq, now.Add(20*time.Minute), true)
	revokedAt := now.Add(30 * time.Minute)
	revoked, err := governance.RevokeGrant(owner, people, "tenant.test", grant.ID, func() time.Time { return revokedAt })
	if err != nil {
		t.Fatal(err)
	}
	check(created.Seq, now.Add(40*time.Minute), true) // before revocation was known
	check(revoked.Seq, now.Add(20*time.Minute), true) // known revocation, earlier effective time
	check(revoked.Seq, now.Add(40*time.Minute), false)
	if _, err = governance.CheckGrantAt(ctx, people, grant.ID, "operator", "execute", "target", revoked.Seq+1, now); err == nil {
		t.Fatal("unknown future position accepted")
	}
}

// Product-shaped data remains a domain fixture: this proves the Kernel/Gate
// substrate, not Product schema enforcement at the HTTP boundary.
func TestGovernedProductGraphHistory(t *testing.T) {
	_, pd := database(t)
	_, dd := database(t)
	productDB, productDSN := database(t)
	open := func(d string) *store.PostgresStore {
		t.Helper()
		s, err := store.NewPostgresStore(d)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	people, decisions, product := open(pd), open(dd), open(productDSN)
	now := time.Now().UTC()
	key := []byte("0123456789abcdef0123456789abcdef")
	v := auth.Verifier{Key: key, Issuer: "test-issuer", Audience: "garden", Now: func() time.Time { return now }}
	principal := auth.Principal{Subject: "service:product-test", Participant: "person:owner", Tenant: "tenant.test", Issuer: "test-issuer", Audience: "garden", Scopes: []string{"garden.genesis", "people.grant", "decision.approve", "ledger.apply", "ledger.plan", "ledger.read:product"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	ctx, err := v.Authenticate(context.Background(), fixtureToken(t, principal, key), "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	id := ledgeridentity.Identity{Tenant: "tenant.test", Ledger: "product", Validator: productledger.ValidatorID}
	if err = ledgeridentity.BindNew(ctx, product, id, now); err != nil {
		t.Fatal(err)
	}
	if err = ledgeridentity.Require(ctx, product, id); err != nil {
		t.Fatal(err)
	}
	if err = ledgeridentity.Require(ctx, product, ledgeridentity.Identity{Tenant: "tenant.test", Ledger: "other", Validator: id.Validator}); err == nil {
		t.Fatal("mismatched Ledger identity accepted")
	}
	if err = ledgeridentity.BindNew(ctx, product, id, now); err == nil {
		t.Fatal("duplicate binding accepted")
	}
	if _, err = productDB.Exec(`UPDATE garden_ledger_identity SET validator_id='other'`); err == nil {
		t.Fatal("identity amendment accepted")
	}
	if _, err = genesis.Establish(ctx, people, genesis.Spec{TenantID: "tenant.test", LedgerID: "people", OwnerID: principal.Participant, AuthorityUntil: now.Add(time.Hour)}, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	for _, permission := range []string{"approve", "execute"} {
		g := governance.Grant{ID: "grant:" + permission, Subject: principal.Participant, Permission: permission, TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(30 * time.Minute)}
		if _, err = governance.CreateGrant(ctx, people, "tenant.test", g, func() time.Time { return now }); err != nil {
			t.Fatal(err)
		}
	}
	sources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: "product", Now: func() time.Time { return now }}
	gate := gardengate.PrincipalGate{Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: func() time.Time { return now }}, Tenant: "tenant.test"}
	gate.Standing = productledger.StandingAuthorizer(people, product, func() time.Time { return now })
	svc := kernel.NewServiceWithValidators(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize, map[string]kernel.ValidateEffect{productledger.ValidatorID: productledger.ValidateEffect})
	unguarded := kernel.NewService(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize)
	apply := func(approval string, intents ...domain.Intent) *domain.Operation {
		t.Helper()
		p, e := svc.Plan(ctx, kernel.PlanRequest{ActorID: principal.Participant, Intents: intents})
		if e != nil {
			t.Fatal(e)
		}
		// No approval means no effect.
		if _, e = svc.Apply(ctx, kernel.ApplyRequest{ActorID: principal.Participant, PlanID: p.ID, PlanHash: p.Hash, ResolutionID: "missing"}); e == nil {
			t.Fatal("unapproved Product plan applied")
		}
		if _, e = governance.Approve(ctx, people, decisions, "tenant.test", "grant:approve", "product", approval, p.ID, p.Hash, principal.Participant, "grant:execute", now.Add(time.Minute), func() time.Time { return now }); e != nil {
			t.Fatal(e)
		}
		if _, e = unguarded.Apply(ctx, kernel.ApplyRequest{ActorID: principal.Participant, PlanID: p.ID, PlanHash: p.Hash, ResolutionID: approval}); e == nil {
			t.Fatal("bound Product Ledger accepted an unregistered validator")
		}
		op, e := svc.Apply(ctx, kernel.ApplyRequest{ActorID: principal.Participant, PlanID: p.ID, PlanHash: p.Hash, ResolutionID: approval})
		if e != nil {
			t.Fatal(e)
		}
		return op
	}
	meta := func(kind string) map[string]interface{} {
		data := map[string]interface{}{}
		switch kind {
		case "product":
			data["description"] = "Product description"
			data["purpose"] = "Product purpose"
		case "goal":
			data["outcome"] = "Desired outcome"
		case "job":
			data["jobToBeDone"] = "When needed, accomplish an outcome"
		case "work-item":
			data["description"] = "Bounded change"
			data["snapshotMetadata"] = map[string]interface{}{"increment": "F1"}
		}
		return map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": kind, "data": data}
	}
	node := func(id, title, kind string) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": meta(kind)}}
	}
	link := func(id, from, to string) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": id, "from_node_id": from, "to_node_id": to, "type": "contains"}}
	}
	first := apply("approval:tree", node("product:p", "Product", "product"), node("goal:g", "Goal", "goal"), node("job:j", "Job", "job"), node("work:w", "Original", "work-item"), link("link:pg", "product:p", "goal:g"), link("link:gj", "goal:g", "job:j"), link("link:jw", "job:j", "work:w"))
	second := apply("approval:amend", domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:w", "title": "Amended", "meta": meta("work-item")}})
	// Routine policy classifies exact effects but is not an authority grant.
	routineScope := productledger.RoutineScope{ProductID: "product:p", JobIDs: []string{"job:j"}, AllowedIncrements: []string{"F1"}, PolicyVersion: productledger.RoutinePolicyVersion}
	classify := func(want bool, intents ...domain.Intent) {
		t.Helper()
		p, e := svc.Plan(ctx, kernel.PlanRequest{ActorID: principal.Participant, Intents: intents})
		if e != nil {
			t.Fatal(e)
		}
		tx, e := product.OpenTx(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		e = productledger.CheckRoutineEffects(ctx, tx, *p, routineScope)
		if (e == nil) != want {
			t.Fatalf("routine classification want %v, error %v", want, e)
		}
	}
	progressMeta := meta("work-item")
	progressMeta["data"].(map[string]interface{})["status"] = "in-progress"
	progress := domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:w", "title": "Amended", "meta": progressMeta}}
	classify(true, progress)
	classify(true, node("work:new", "New", "work-item"), link("link:new", "job:j", "work:new"))
	changedScope := meta("work-item")
	changedScope["data"].(map[string]interface{})["description"] = "Potentially different scope"
	classify(false, domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:w", "title": "Amended", "meta": changedScope}})
	changedAcceptance := meta("work-item")
	changedAcceptance["data"].(map[string]interface{})["acceptanceCriteria"] = []interface{}{"changed"}
	classify(false, domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:w", "title": "Amended", "meta": changedAcceptance}})
	classify(false, progress, domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "product:p", "title": "Product", "meta": meta("product")}})
	completeMeta := meta("work-item")
	completeMeta["data"].(map[string]interface{})["status"] = "complete"
	complete := domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:w", "title": "Amended", "meta": completeMeta}}
	classify(false, complete)
	classify(true, complete, domain.Intent{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "routine:evidence", "node_id": "work:w", "content_ref": "https://example.invalid/evidence", "meta": map[string]interface{}{"title": "Evidence", "relationship": "evidence"}}})
	third := apply("approval:evidence", domain.Intent{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "evidence:w", "node_id": "work:w", "content_ref": "https://example.invalid/proof", "media_type": "text/plain", "byte_size": float64(0), "meta": map[string]interface{}{"title": "Evidence"}}}, domain.Intent{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "material:reference", "node_id": "product:p", "content_ref": "https://example.invalid/reference", "meta": map[string]interface{}{"title": "External reference"}}})
	// Exercise raw HTTP: even an exact, durably approved plan must satisfy
	// Product rules at the authoritative transaction, not a client adapter.
	materialRoot := t.TempDir()
	if err := os.Chmod(materialRoot, 0700); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(api.Server{Verifier: v, Ledgers: map[string]api.Ledger{"product": {Service: svc, Store: product, Tenant: "tenant.test"}}, MaterialRoot: materialRoot})
	defer server.Close()
	post := func(path string, body interface{}) *http.Response {
		t.Helper()
		data, e := json.Marshal(body)
		if e != nil {
			t.Fatal(e)
		}
		r, e := http.NewRequest(http.MethodPost, server.URL+path, bytes.NewReader(data))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Authorization", "Bearer "+fixtureToken(t, principal, key))
		r.Header.Set("Content-Type", "application/json")
		response, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		return response
	}
	rejected := []struct {
		name   string
		intent domain.Intent
	}{
		{"missing-purpose", domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "product:bad", "title": "Bad", "meta": map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "product", "data": map[string]interface{}{"description": "Incomplete"}}}}},
		{"bad-hierarchy", link("link:bad", "product:p", "work:w")},
		{"orphan", node("job:orphan", "Orphan", "job")},
		{"retire-parent", domain.Intent{Kind: domain.IntentRetireLink, Payload: map[string]interface{}{"link_id": "link:jw"}}},
		{"change-type", domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:w", "title": "Bad", "meta": meta("goal")}}},
		{"bad-status", domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:w", "title": "Bad", "meta": map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "work-item", "data": map[string]interface{}{"description": "Valid", "status": 7}}}}},
		{"bad-material", domain.Intent{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "bad:material", "node_id": "work:w", "content_ref": "not-a-url", "media_type": "text/plain", "byte_size": float64(0), "meta": map[string]interface{}{"title": "Evidence"}}}},
	}
	for _, tc := range rejected {
		r := post("/v1/ledgers/product/plan", map[string]interface{}{"intents": []domain.Intent{tc.intent}})
		var plan domain.Plan
		if r.StatusCode != http.StatusOK || json.NewDecoder(r.Body).Decode(&plan) != nil {
			t.Fatalf("raw plan %s failed", tc.name)
		}
		r.Body.Close()
		approval := "approval:" + tc.name
		if _, e := governance.Approve(ctx, people, decisions, "tenant.test", "grant:approve", "product", approval, plan.ID, plan.Hash, principal.Participant, "grant:execute", now.Add(time.Minute), func() time.Time { return now }); e != nil {
			t.Fatal(e)
		}
		r = post("/v1/ledgers/product/apply", map[string]interface{}{"plan_id": plan.ID, "plan_hash": plan.Hash, "approval_id": approval})
		r.Body.Close()
		if r.StatusCode == http.StatusOK {
			t.Fatalf("invalid graph %s was applied", tc.name)
		}
	}
	position, err := product.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil || position != third.Seq {
		t.Fatalf("invalid Product change altered history: %d %v", position, err)
	}
	tx, err := product.OpenTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	old, err := tx.GetNode(ctx, "work:w", first.Seq)
	if err != nil || old.Title != "Original" {
		t.Fatalf("original node: %+v %v", old, err)
	}
	current, err := tx.GetNode(ctx, "work:w", second.Seq)
	if err != nil || current.Title != "Amended" {
		t.Fatalf("amended node: %+v %v", current, err)
	}
	relation, err := tx.GetLink(ctx, "link:jw", second.Seq)
	if err != nil || relation.FromNodeID != "job:j" || relation.ToNodeID != "work:w" {
		t.Fatalf("relationship: %+v %v", relation, err)
	}
	before, err := tx.GetMaterialsForNode(ctx, "work:w", second.Seq)
	if err != nil || len(before) != 0 {
		t.Fatalf("evidence appeared before association: %+v %v", before, err)
	}
	after, err := tx.GetMaterialsForNode(ctx, "work:w", third.Seq)
	if err != nil || len(after) != 1 || after[0].ID != "evidence:w" || after[0].Meta["title"] != "Evidence" {
		t.Fatalf("evidence history: %+v %v", after, err)
	}
	unknown, err := tx.GetMaterial(ctx, "material:reference", third.Seq)
	if err != nil || unknown.ByteSize != nil || unknown.MediaType != nil {
		t.Fatalf("unknown Material attributes were invented: %+v %v", unknown, err)
	}
	known, err := tx.GetMaterial(ctx, "evidence:w", third.Seq)
	if err != nil || known.ByteSize == nil || *known.ByteSize != 0 || known.MediaType == nil || *known.MediaType != "text/plain" {
		t.Fatalf("known Material attributes were lost: %+v %v", known, err)
	}
	if err = product.RebuildGraphProjections(ctx); err != nil {
		t.Fatal(err)
	}
	if err = product.VerifyProjections(ctx); err != nil {
		t.Fatalf("Material reconstruction: %v", err)
	}
	// Compile a synthetic portable snapshot using the actual TypeScript Product
	// adapter, then submit its intents to the bound Product Ledger and Gate.
	fixturePath := filepath.Join(t.TempDir(), "product-import-intents.json")
	compiler := exec.Command("npm", "test", "--", "--run", "src/domains/product/import-fixture-live.test.ts")
	compiler.Dir = "../../components/registry"
	compiler.Env = append(os.Environ(), "GA_IMPORT_FIXTURE_PATH="+fixturePath)
	if output, e := compiler.CombinedOutput(); e != nil {
		t.Fatalf("synthetic import compilation failed: %v\n%s", e, output)
	}
	content, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	var importIntents []domain.Intent
	if err = json.Unmarshal(content, &importIntents); err != nil {
		t.Fatal(err)
	}
	var importCandidates []store.IdentityCandidate
	for _, intent := range importIntents {
		var kind, key string
		switch intent.Kind {
		case domain.IntentCreateNode:
			kind, key = "node", "node_id"
		case domain.IntentCreateLink:
			kind, key = "link", "link_id"
		case domain.IntentCreateMaterial:
			kind, key = "material", "material_id"
		default:
			t.Fatalf("unexpected import intent %s", intent.Kind)
		}
		identity, ok := intent.Payload[key].(string)
		if !ok {
			t.Fatal("missing import identity")
		}
		importCandidates = append(importCandidates, store.IdentityCandidate{Kind: kind, ID: identity})
	}
	beforeImportAudit, err := product.AuditIdentities(ctx, importCandidates)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range beforeImportAudit.Entries {
		if item.SeenInHistory {
			t.Fatal("synthetic import identity already used")
		}
	}
	prepareBuild := exec.Command("npm", "run", "build")
	prepareBuild.Dir = "../../components/registry"
	if output, err := prepareBuild.CombinedOutput(); err != nil {
		t.Fatalf("build initial-load CLI: %v %s", err, output)
	}
	preparer := principal
	preparer.Scopes = []string{"ledger.audit-identities:product", "ledger.plan"}
	prepareCLI := exec.Command("node", "dist/domains/product/cli.js", "prepare-initial-load")
	prepareCLI.Dir = "../../components/registry"
	prepareCLI.Env = append(os.Environ(), "GARDEN_PRODUCT_API="+server.URL, "GARDEN_TENANT=tenant.test", "GARDEN_PARTICIPANT_TOKEN="+fixtureToken(t, preparer, key))
	prepareCLI.Stdin = bytes.NewReader(content)
	preparedOutput, err := prepareCLI.Output()
	if err != nil {
		t.Fatalf("initial-load CLI: %v", err)
	}
	var prepared struct {
		Audit struct{ Position int64 }
		Plan  struct {
			ID   string
			AsOf int64 `json:"asof_seq"`
		}
	}
	if err = json.Unmarshal(preparedOutput, &prepared); err != nil || prepared.Plan.ID == "" || prepared.Audit.Position != beforeImportAudit.Position || prepared.Plan.AsOf != beforeImportAudit.Position {
		t.Fatalf("prepared initial load: %+v %v", prepared, err)
	}
	imported := apply("approval:import-fixture", importIntents...)
	afterImportAudit, err := product.AuditIdentities(ctx, importCandidates)
	if err != nil || afterImportAudit.Position != imported.Seq {
		t.Fatalf("post-import audit: %v", err)
	}
	for _, item := range afterImportAudit.Entries {
		if !item.SeenInHistory {
			t.Fatal("imported identity missing from history audit")
		}
	}
	// A repeated or conflicting initial load must never silently merge or
	// append a partial graph. Only disposable synthetic context is used.
	for i, conflict := range []bool{false, true} {
		intents := append([]domain.Intent(nil), importIntents...)
		if conflict {
			first := intents[0]
			payload := make(map[string]interface{}, len(first.Payload))
			for key, value := range first.Payload {
				payload[key] = value
			}
			payload["title"] = "Conflicting synthetic Product"
			first.Payload = payload
			intents[0] = first
		}
		p, e := svc.Plan(ctx, kernel.PlanRequest{ActorID: principal.Participant, Intents: intents})
		if e != nil {
			t.Fatal(e)
		}
		approval := fmt.Sprintf("approval:repeat-import-%d", i)
		if _, e = governance.Approve(ctx, people, decisions, "tenant.test", "grant:approve", "product", approval, p.ID, p.Hash, principal.Participant, "grant:execute", now.Add(time.Minute), func() time.Time { return now }); e != nil {
			t.Fatal(e)
		}
		if _, e = svc.Apply(ctx, kernel.ApplyRequest{ActorID: principal.Participant, PlanID: p.ID, PlanHash: p.Hash, ResolutionID: approval}); e == nil {
			t.Fatal("repeated or conflicting import accepted")
		}
		position, e := product.ResolveAsOf(ctx, domain.AsOf{})
		if e != nil || position != imported.Seq {
			t.Fatalf("failed import altered authoritative history: %d %v", position, e)
		}
	}
	workMeta := func(status string) map[string]interface{} {
		m := meta("work-item")
		m["data"] = map[string]interface{}{"description": "Discovered bounded work", "snapshotMetadata": map[string]interface{}{"status": status, "acceptanceEvidence": "Verified", "increment": "F1"}}
		return m
	}
	apply("approval:discovered-work", domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "work:discovered", "title": "Discovered", "meta": workMeta("planned")}}, link("link:discovered", "job:import-fixture", "work:discovered"))
	apply("approval:complete-work", domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:discovered", "title": "Discovered", "meta": workMeta("complete")}})
	last := apply("approval:work-evidence", domain.Intent{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "evidence:discovered", "node_id": "work:discovered", "content_ref": "https://example.invalid/test", "media_type": "text/plain", "byte_size": float64(0), "meta": map[string]interface{}{"title": "Verification"}}})
	deniedPrincipal := principal
	deniedPrincipal.Scopes = []string{"ledger.read:other"}
	roundTripPath := filepath.Join(t.TempDir(), "roundtrip-intents.json")
	worker := exec.Command("npm", "test", "--", "--run", "src/domains/product/export-live.test.ts")
	worker.Dir = "../../components/registry"
	worker.Env = append(os.Environ(), "GA_PRODUCT_API="+server.URL, "GA_PRODUCT_TOKEN="+fixtureToken(t, principal, key), "GA_PRODUCT_DENIED="+fixtureToken(t, deniedPrincipal, key), fmt.Sprintf("GA_PRODUCT_FIRST=%d", first.Seq), fmt.Sprintf("GA_PRODUCT_LAST=%d", last.Seq), fmt.Sprintf("GA_IMPORTED_AT=%d", imported.Seq), "GA_ROUNDTRIP_INTENTS_PATH="+roundTripPath)
	if output, e := worker.CombinedOutput(); e != nil {
		t.Fatalf("Product historical export failed: %v\n%s", e, output)
	}
	// Apply the exported synthetic snapshot to a second, empty Product Ledger.
	// The two isolated schemas stand in for distinct Gardens; no real data is used.
	_, destinationDSN := database(t)
	destination := open(destinationDSN)
	if e := ledgeridentity.BindNew(ctx, destination, id, now); e != nil {
		t.Fatal(e)
	}
	destinationSources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: "product", Now: func() time.Time { return now }}
	destinationGate := gardengate.PrincipalGate{Gate: gardengate.Gate{Approvals: destinationSources, Authority: destinationSources, Now: func() time.Time { return now }}, Tenant: "tenant.test"}
	destinationService := kernel.NewServiceWithValidators(destination, planner.NewPlanner(destination, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), destinationGate.Authorize, map[string]kernel.ValidateEffect{productledger.ValidatorID: productledger.ValidateEffect})
	roundTripBytes, e := os.ReadFile(roundTripPath)
	if e != nil {
		t.Fatal(e)
	}
	var roundTripIntents []domain.Intent
	if e = json.Unmarshal(roundTripBytes, &roundTripIntents); e != nil {
		t.Fatal(e)
	}
	roundTripPlan, e := destinationService.Plan(ctx, kernel.PlanRequest{ActorID: principal.Participant, Intents: roundTripIntents})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = governance.Approve(ctx, people, decisions, "tenant.test", "grant:approve", "product", "approval:roundtrip", roundTripPlan.ID, roundTripPlan.Hash, principal.Participant, "grant:execute", now.Add(time.Minute), func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	if _, e = destinationService.Apply(ctx, kernel.ApplyRequest{ActorID: principal.Participant, PlanID: roundTripPlan.ID, PlanHash: roundTripPlan.Hash, ResolutionID: "approval:roundtrip"}); e != nil {
		t.Fatal(e)
	}
	destinationServer := httptest.NewServer(api.Server{Verifier: v, Ledgers: map[string]api.Ledger{"product": {Service: destinationService, Store: destination, Tenant: "tenant.test"}}})
	defer destinationServer.Close()
	compare := exec.Command("npm", "test", "--", "--run", "src/domains/product/roundtrip-live.test.ts")
	compare.Dir = "../../components/registry"
	compare.Env = append(os.Environ(), "GA_ROUNDTRIP_SOURCE="+server.URL, "GA_ROUNDTRIP_DEST="+destinationServer.URL, "GA_ROUNDTRIP_TOKEN="+fixtureToken(t, principal, key), fmt.Sprintf("GA_ROUNDTRIP_AT=%d", last.Seq))
	if output, e := compare.CombinedOutput(); e != nil {
		t.Fatalf("Product round trip failed: %v\n%s", e, output)
	}
	// Independently start the actual bound Product service, stop it completely,
	// restart it against the same database and repeat historical export.
	bin := filepath.Join(t.TempDir(), "garden-product-ledger")
	build := exec.Command("go", "build", "-o", bin, "./cmd/garden-ledger")
	build.Dir = "../.."
	if output, e := build.CombinedOutput(); e != nil {
		t.Fatalf("build Product process: %v %s", e, output)
	}
	realNow := time.Now().UTC()
	processPrincipal := principal
	processPrincipal.IssuedAt = realNow.Add(-time.Minute).Unix()
	processPrincipal.ExpiresAt = realNow.Add(5 * time.Minute).Unix()
	processDenied := deniedPrincipal
	processDenied.IssuedAt, processDenied.ExpiresAt = processPrincipal.IssuedAt, processPrincipal.ExpiresAt
	secondPrincipal := processPrincipal
	secondPrincipal.Subject = "software:second"
	secondPrincipal.Participant = "software:second"
	runtimeStateDir := t.TempDir()
	if e := os.Chmod(runtimeStateDir, 0700); e != nil {
		t.Fatal(e)
	}
	runtimeStateDir2 := t.TempDir()
	if e := os.Chmod(runtimeStateDir2, 0700); e != nil {
		t.Fatal(e)
	}
	for iteration := 0; iteration < 2; iteration++ {
		child := exec.Command(bin)
		child.Env = append(os.Environ(), "GARDEN_TARGET_DSN="+productDSN, "GARDEN_PEOPLE_DSN="+pd, "GARDEN_DECISION_DSN="+dd, "GARDEN_TENANT=tenant.test", "GARDEN_LEDGER_ID=product", "GARDEN_ISSUER=test-issuer", "GARDEN_AUDIENCE=garden", "GARDEN_AUTH_KEY_BASE64="+base64.StdEncoding.EncodeToString(key), "GARDEN_BIND=127.0.0.1:0")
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
				child.Process.Kill()
				child.Wait()
			}
		})
		line, e := bufio.NewReader(pipe).ReadString('\n')
		if e != nil {
			child.Wait()
			t.Fatalf("Product process startup: %v %s", e, stderr.String())
		}
		address := "http://" + strings.TrimSpace(strings.TrimPrefix(line, "listening "))
		readback := exec.Command("npm", "test", "--", "--run", "src/domains/product/export-live.test.ts")
		readback.Dir = "../../components/registry"
		readback.Env = append(os.Environ(), "GA_PRODUCT_API="+address, "GA_PRODUCT_TOKEN="+fixtureToken(t, processPrincipal, key), "GA_PRODUCT_DENIED="+fixtureToken(t, processDenied, key), "GA_PRODUCT_SECOND_TOKEN="+fixtureToken(t, secondPrincipal, key), fmt.Sprintf("GA_PRODUCT_FIRST=%d", first.Seq), fmt.Sprintf("GA_PRODUCT_LAST=%d", last.Seq), fmt.Sprintf("GA_IMPORTED_AT=%d", imported.Seq), "GA_RUNTIME_STATE_DIR="+runtimeStateDir, "GA_RUNTIME_STATE_DIR_2="+runtimeStateDir2, fmt.Sprintf("GA_RUNTIME_EXPECT_CACHE=%d", iteration))
		if output, e := readback.CombinedOutput(); e != nil {
			t.Fatalf("Product process export: %v\n%s", e, output)
		}
		if iteration == 1 {
			// A fresh exact approval also permits a new authoritative change
			// through the independently restarted Product process.
			requestJSON, e := json.Marshal(map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:discovered", "title": "Discovered after restart", "meta": workMeta("complete")}}}})
			if e != nil {
				t.Fatal(e)
			}
			request, e := http.NewRequest(http.MethodPost, address+"/v1/ledgers/product/plan", bytes.NewReader(requestJSON))
			if e != nil {
				t.Fatal(e)
			}
			request.Header.Set("Authorization", "Bearer "+fixtureToken(t, processPrincipal, key))
			request.Header.Set("Content-Type", "application/json")
			response, e := http.DefaultClient.Do(request)
			if e != nil {
				t.Fatal(e)
			}
			var p domain.Plan
			if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&p) != nil {
				response.Body.Close()
				t.Fatal("restarted Product planning failed")
			}
			response.Body.Close()
			if _, e = governance.Approve(ctx, people, decisions, "tenant.test", "grant:approve", "product", "approval:after-restart", p.ID, p.Hash, principal.Participant, "grant:execute", time.Now().Add(time.Minute), time.Now); e != nil {
				t.Fatal(e)
			}
			requestJSON, _ = json.Marshal(map[string]string{"plan_id": p.ID, "plan_hash": p.Hash, "approval_id": "approval:after-restart"})
			request, e = http.NewRequest(http.MethodPost, address+"/v1/ledgers/product/apply", bytes.NewReader(requestJSON))
			if e != nil {
				t.Fatal(e)
			}
			request.Header.Set("Authorization", "Bearer "+fixtureToken(t, processPrincipal, key))
			request.Header.Set("Content-Type", "application/json")
			response, e = http.DefaultClient.Do(request)
			if e != nil {
				t.Fatal(e)
			}
			if response.StatusCode != http.StatusOK {
				response.Body.Close()
				t.Fatalf("restarted Product apply status %d", response.StatusCode)
			}
			response.Body.Close()
			current, e := product.ResolveAsOf(ctx, domain.AsOf{})
			if e != nil {
				t.Fatal(e)
			}
			newTx, e := product.OpenTx(ctx)
			if e != nil {
				t.Fatal(e)
			}
			node, e := newTx.GetNode(ctx, "work:discovered", current)
			newTx.Rollback()
			if e != nil || node.Title != "Discovered after restart" {
				t.Fatalf("restarted mutation not recorded: %+v %v", node, e)
			}
		}
		if e = child.Process.Signal(syscall.SIGTERM); e != nil {
			t.Fatal(e)
		}
		if e = child.Wait(); e != nil {
			t.Fatalf("Product process shutdown: %v %s", e, stderr.String())
		}
		if iteration == 0 {
			// A separate participant process can inspect retained, explicitly
			// stale context while the authoritative process is stopped.
			for _, participant := range []struct{ cacheID, stateDir string }{{"untrusted-caller", runtimeStateDir}, {"software:second", runtimeStateDir2}} {
				offline := exec.Command("node", "dist/domains/product/cli.js", "runtime-show", "product:p")
				offline.Dir = "../../components/registry"
				offline.Env = append(os.Environ(), "GARDEN_TENANT=tenant.test", "GARDEN_PARTICIPANT_CACHE_ID="+participant.cacheID, "GARDEN_PARTICIPANT_STATE_DIR="+participant.stateDir)
				output, e := offline.CombinedOutput()
				if e != nil {
					t.Fatalf("offline participant context: %v %s", e, output)
				}
				var retained struct {
					Source struct {
						State    string `json:"state"`
						Position int64  `json:"position"`
					} `json:"source"`
				}
				if json.Unmarshal(output, &retained) != nil || retained.Source.State != "stale" || retained.Source.Position != last.Seq {
					t.Fatalf("offline participant state invalid: %s", output)
				}
			}
		}
	}
	// A separately authenticated software participant executes an owner-approved
	// plan under a scoped People grant; it cannot issue or approve its own grant.
	software := auth.Principal{Subject: "service:codex-fixture", Participant: "software:codex-fixture", Tenant: "tenant.test", Issuer: "test-issuer", Audience: "garden", Scopes: []string{"ledger.plan", "ledger.apply", "ledger.read:product"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	softwareToken := fixtureToken(t, software, key)
	softwareCtx, e := v.Authenticate(context.Background(), softwareToken, "ledger.apply")
	if e != nil {
		t.Fatal(e)
	}
	grant := governance.Grant{ID: "grant:software-execute", Subject: software.Participant, Permission: "execute", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(30 * time.Minute)}
	if _, e = governance.CreateGrant(softwareCtx, people, "tenant.test", grant, func() time.Time { return now }); e == nil {
		t.Fatal("software participant created its own authority")
	}
	if _, e = governance.CreateGrant(ctx, people, "tenant.test", grant, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	softwarePost := func(path string, body interface{}) *http.Response {
		data, e := json.Marshal(body)
		if e != nil {
			t.Fatal(e)
		}
		r, e := http.NewRequest(http.MethodPost, server.URL+path, bytes.NewReader(data))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Authorization", "Bearer "+softwareToken)
		r.Header.Set("Content-Type", "application/json")
		response, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		return response
	}
	softwarePlan := func(title string) domain.Plan {
		r := softwarePost("/v1/ledgers/product/plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:discovered", "title": title, "meta": workMeta("complete")}}}})
		defer r.Body.Close()
		var p domain.Plan
		if r.StatusCode != http.StatusOK || json.NewDecoder(r.Body).Decode(&p) != nil {
			t.Fatal("software participant could not plan")
		}
		return p
	}
	p := softwarePlan("Software participant update")
	if _, e = governance.Approve(softwareCtx, people, decisions, "tenant.test", "grant:approve", "product", "approval:self", p.ID, p.Hash, software.Participant, grant.ID, now.Add(time.Minute), func() time.Time { return now }); e == nil {
		t.Fatal("software participant approved its own plan")
	}
	if _, e = governance.Approve(ctx, people, decisions, "tenant.test", "grant:approve", "product", "approval:software", p.ID, p.Hash, software.Participant, grant.ID, now.Add(time.Minute), func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	if _, e = svc.Apply(softwareCtx, kernel.ApplyRequest{ActorID: principal.Participant, PlanID: p.ID, PlanHash: p.Hash, ResolutionID: "approval:software"}); e == nil {
		t.Fatal("software participant impersonated owner")
	}
	r := softwarePost("/v1/ledgers/product/apply", map[string]string{"plan_id": p.ID, "plan_hash": p.Hash, "approval_id": "approval:software"})
	if r.StatusCode != http.StatusOK {
		r.Body.Close()
		t.Fatalf("software approved apply failed: %d", r.StatusCode)
	}
	r.Body.Close()
	revoked := softwarePlan("Must not apply after revocation")
	if _, e = governance.Approve(ctx, people, decisions, "tenant.test", "grant:approve", "product", "approval:software-revoked", revoked.ID, revoked.Hash, software.Participant, grant.ID, now.Add(time.Minute), func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	if _, e = governance.RevokeGrant(ctx, people, "tenant.test", grant.ID, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	beforeRevoked, e := product.ResolveAsOf(ctx, domain.AsOf{})
	if e != nil {
		t.Fatal(e)
	}
	r = softwarePost("/v1/ledgers/product/apply", map[string]string{"plan_id": revoked.ID, "plan_hash": revoked.Hash, "approval_id": "approval:software-revoked"})
	if r.StatusCode == http.StatusOK {
		r.Body.Close()
		t.Fatal("revoked software authority applied")
	}
	r.Body.Close()
	afterRevoked, e := product.ResolveAsOf(ctx, domain.AsOf{})
	if e != nil || afterRevoked != beforeRevoked {
		t.Fatalf("revoked attempt changed authoritative history: %d %v", afterRevoked, e)
	}
	// Standing scope is granted and amended by the owner; direct API requests
	// carry the grant reference but may not create or expand their own grant.
	manager := governance.Grant{ID: "grant:product-manager", Subject: principal.Participant, Permission: "manage", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(30 * time.Minute)}
	if _, e = governance.CreateGrant(ctx, people, "tenant.test", manager, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	routine := governance.Grant{ID: "grant:software-routine", Subject: software.Participant, Permission: "routine", TargetLedger: "product", TargetResource: "product:p", AllowedResources: []string{"job:j"}, AllowedIncrements: []string{"F1"}, PolicyVersion: productledger.RoutinePolicyVersion, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Minute)}
	if _, e = governance.CreateGrant(softwareCtx, people, "tenant.test", routine, func() time.Time { return now }); e == nil {
		t.Fatal("software self-granted routine authority")
	}
	if _, e = governance.CreateGrant(ctx, people, "tenant.test", routine, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	amendGrant := governance.Grant{ID: routine.ID, TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(2 * time.Minute)}
	if _, e = governance.ManageGrant(ctx, people, "tenant.test", manager.ID, "amend", amendGrant, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	if _, e = governance.ManageGrant(softwareCtx, people, "tenant.test", manager.ID, "amend", amendGrant, func() time.Time { return now }); e == nil {
		t.Fatal("software participant amended its own authority")
	}
	planRoutine := func(intents ...domain.Intent) domain.Plan {
		t.Helper()
		r := softwarePost("/v1/ledgers/product/plan", map[string]interface{}{"intents": intents})
		defer r.Body.Close()
		var plan domain.Plan
		if r.StatusCode != http.StatusOK || json.NewDecoder(r.Body).Decode(&plan) != nil {
			t.Fatal("routine plan failed")
		}
		return plan
	}
	applyRoutine := func(plan domain.Plan, grantID string, allowed bool) *domain.Operation {
		t.Helper()
		before, e := product.ResolveAsOf(ctx, domain.AsOf{})
		if e != nil {
			t.Fatal(e)
		}
		r := softwarePost("/v1/ledgers/product/apply", map[string]string{"plan_id": plan.ID, "plan_hash": plan.Hash, "approval_id": "standing:" + grantID})
		defer r.Body.Close()
		if (r.StatusCode == http.StatusOK) != allowed {
			t.Fatalf("standing apply status %d, allowed %v", r.StatusCode, allowed)
		}
		if !allowed {
			after, e := product.ResolveAsOf(ctx, domain.AsOf{})
			if e != nil || before != after {
				t.Fatal("denied standing plan altered history")
			}
			return nil
		}
		var op domain.Operation
		if e := json.NewDecoder(r.Body).Decode(&op); e != nil {
			t.Fatal(e)
		}
		return &op
	}
	newRoutine := planRoutine(node("work:routine", "Routine item", "work-item"), link("link:routine", "job:j", "work:routine"))
	createdRoutine := applyRoutine(newRoutine, routine.ID, true)
	if createdRoutine.Authorization == nil || createdRoutine.Authorization.Kind != "standing" || createdRoutine.Authorization.Reference != routine.ID || createdRoutine.Authorization.PolicyVersion != productledger.RoutinePolicyVersion || createdRoutine.Authorization.AuthorityLedger != "people" || createdRoutine.Authorization.AuthorityPosition == 0 || createdRoutine.ActorID != software.Participant {
		t.Fatalf("standing provenance missing: %+v", createdRoutine.Authorization)
	}
	readOpTx, e := product.OpenTx(ctx)
	if e != nil {
		t.Fatal(e)
	}
	savedRoutine, e := readOpTx.GetOperation(ctx, createdRoutine.Seq)
	readOpTx.Rollback()
	if e != nil || savedRoutine.Authorization == nil || savedRoutine.Authorization.Reference != routine.ID || savedRoutine.Authorization.PolicyVersion != productledger.RoutinePolicyVersion {
		t.Fatalf("standing provenance not durable: %+v %v", savedRoutine, e)
	}
	applyRoutine(planRoutine(progress), routine.ID, true)
	// The Product command composes the same standing policy in a separately
	// started service, rather than relying on the in-process test server.
	independentPlan := planRoutine(node("work:independent-routine", "Independent", "work-item"), link("link:independent-routine", "job:j", "work:independent-routine"))
	standalone := exec.Command(bin)
	standalone.Env = append(os.Environ(), "GARDEN_TARGET_DSN="+productDSN, "GARDEN_PEOPLE_DSN="+pd, "GARDEN_DECISION_DSN="+dd, "GARDEN_TENANT=tenant.test", "GARDEN_LEDGER_ID=product", "GARDEN_ISSUER=test-issuer", "GARDEN_AUDIENCE=garden", "GARDEN_AUTH_KEY_BASE64="+base64.StdEncoding.EncodeToString(key), "GARDEN_BIND=127.0.0.1:0")
	pipe, e := standalone.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	var standErr bytes.Buffer
	standalone.Stderr = &standErr
	if e = standalone.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if standalone.ProcessState == nil {
			standalone.Process.Kill()
			standalone.Wait()
		}
	})
	line, e := bufio.NewReader(pipe).ReadString('\n')
	if e != nil {
		standalone.Wait()
		t.Fatalf("standing Product startup: %v %s", e, standErr.String())
	}
	standURL := "http://" + strings.TrimSpace(strings.TrimPrefix(line, "listening "))
	body, e := json.Marshal(map[string]string{"plan_id": independentPlan.ID, "plan_hash": independentPlan.Hash, "approval_id": "standing:" + routine.ID})
	if e != nil {
		t.Fatal(e)
	}
	request, e := http.NewRequest(http.MethodPost, standURL+"/v1/ledgers/product/apply", bytes.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	request.Header.Set("Authorization", "Bearer "+softwareToken)
	request.Header.Set("Content-Type", "application/json")
	response, e := http.DefaultClient.Do(request)
	if e != nil {
		t.Fatal(e)
	}
	var independentOp domain.Operation
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&independentOp) != nil {
		response.Body.Close()
		t.Fatalf("standing independent apply: %d", response.StatusCode)
	}
	response.Body.Close()
	if independentOp.Authorization == nil || independentOp.Authorization.Reference != routine.ID {
		t.Fatal("independent service omitted standing provenance")
	}
	if e = standalone.Process.Signal(syscall.SIGTERM); e != nil {
		t.Fatal(e)
	}
	if e = standalone.Wait(); e != nil {
		t.Fatalf("standing Product shutdown: %v %s", e, standErr.String())
	}
	// A second independently started service verifies asymmetric participant
	// credentials and uses a distinct read-only login for authority Ledgers.
	role := "ga_authority_reader_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	password := strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, e = productDB.Exec(`CREATE ROLE ` + role + ` LOGIN PASSWORD '` + password + `'`); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if _, err := productDB.Exec(`DROP OWNED BY ` + role); err != nil {
			t.Error(err)
		}
		if _, err := productDB.Exec(`DROP ROLE ` + role); err != nil {
			t.Error(err)
		}
	})
	readerDSN := func(raw string) string {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() != "127.0.0.1" || u.Path != "/garden_test" {
			t.Fatal("refusing non-synthetic authority")
		}
		schema := u.Query().Get("search_path")
		if !strings.HasPrefix(schema, "ga_test_") || len(schema) != len("ga_test_")+32 {
			t.Fatal("unexpected synthetic authority schema")
		}
		if _, err = productDB.Exec(`GRANT USAGE ON SCHEMA ` + schema + ` TO ` + role); err != nil {
			t.Fatal(err)
		}
		if _, err = productDB.Exec(`GRANT SELECT ON ALL TABLES IN SCHEMA ` + schema + ` TO ` + role); err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword(role, password)
		return u.String()
	}
	readonlyPeopleDSN, readonlyDecisionDSN := readerDSN(pd), readerDSN(dd)
	writerDSN := func(raw string) string {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() != "127.0.0.1" || u.Path != "/garden_test" {
			t.Fatal("refusing non-synthetic writer")
		}
		schema := u.Query().Get("search_path")
		if !strings.HasPrefix(schema, "ga_test_") || len(schema) != len("ga_test_")+32 {
			t.Fatal("unexpected writer schema")
		}
		role := "ga_writer_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		password := strings.ReplaceAll(uuid.NewString(), "-", "")
		if _, err = productDB.Exec(`CREATE ROLE ` + role + ` LOGIN PASSWORD '` + password + `'`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := productDB.Exec(`DROP OWNED BY ` + role); err != nil {
				t.Error(err)
			}
			if _, err := productDB.Exec(`DROP ROLE ` + role); err != nil {
				t.Error(err)
			}
		})
		for _, statement := range []string{`GRANT USAGE ON SCHEMA ` + schema + ` TO ` + role, `GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA ` + schema + ` TO ` + role, `GRANT USAGE,SELECT,UPDATE ON ALL SEQUENCES IN SCHEMA ` + schema + ` TO ` + role} {
			if _, err = productDB.Exec(statement); err != nil {
				t.Fatal(err)
			}
		}
		u.User = url.UserPassword(role, password)
		return u.String()
	}
	restrictedProductDSN, restrictedPeopleAdminDSN, restrictedDecisionAdminDSN := writerDSN(productDSN), writerDSN(pd), writerDSN(dd)
	productWriter, e := sql.Open("postgres", restrictedProductDSN)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = productWriter.Exec(`CREATE TABLE forbidden_ddl(id int)`); e == nil {
		productWriter.Close()
		t.Fatal("Product writer could modify schema")
	}
	if _, e = productWriter.Exec(`UPDATE operations SET actor_id='forbidden'`); e == nil {
		productWriter.Close()
		t.Fatal("Product writer could rewrite history")
	}
	productWriter.Close()
	readerDB, e := sql.Open("postgres", readonlyPeopleDSN)
	if e != nil {
		t.Fatal(e)
	}
	var readable int
	if e = readerDB.QueryRow(`SELECT count(*) FROM operations`).Scan(&readable); e != nil || readable == 0 {
		readerDB.Close()
		t.Fatal("authority reader cannot read history")
	}
	if _, e = readerDB.Exec(`UPDATE garden_genesis SET owner_id='unauthorised'`); e == nil {
		readerDB.Close()
		t.Fatal("authority reader could mutate genesis")
	}
	if _, e = readerDB.Exec(`CREATE TABLE unexpected_authority_write(id int)`); e == nil {
		readerDB.Close()
		t.Fatal("authority reader could create tables")
	}
	readerDB.Close()
	publicKey, privateKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	credential := governance.Credential{ID: "credential:software-one", Subject: software.Subject, Participant: software.Participant, Issuer: software.Issuer, Audience: software.Audience, AllowedScopes: software.Scopes, EffectiveFrom: now.Add(-2 * time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, e = governance.ManageCredential(softwareCtx, people, "tenant.test", manager.ID, "product", "issue", credential, func() time.Time { return now }); e == nil {
		t.Fatal("software issued its own credential")
	}
	if _, e = governance.ManageCredential(ctx, people, "tenant.test", manager.ID, "product", "issue", credential, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	participantPolicyID := "policy:participant-v1"
	participantPolicy := auth.AlgorithmPolicy{Version: participantPolicyID, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Hour), TokenAlgorithms: []string{"Ed25519"}, ParticipantAlgorithms: []string{"Ed25519"}}
	if _, e = governance.ManageAuthenticationPolicy(ctx, people, "tenant.test", manager.ID, "product", "issue", participantPolicyID, "test-issuer", participantPolicy, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	edSoftware := software
	edSoftware.CredentialID = credential.ID
	asymmetricToken, e := auth.SignEd25519(edSoftware, privateKey)
	if e != nil {
		t.Fatal(e)
	}
	checkCredential := func(c context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(c, people, p, "product", at)
	}
	edVerifier := auth.Verifier{PublicKey: publicKey, Issuer: "test-issuer", Audience: "garden", Now: func() time.Time { return now }, CheckCredential: checkCredential}
	priorAuthenticated, e := edVerifier.Authenticate(context.Background(), asymmetricToken, "ledger.apply")
	if e != nil {
		t.Fatal(e)
	}
	edPlan := planRoutine(node("work:asymmetric", "Asymmetric", "work-item"), link("link:asymmetric", "job:j", "work:asymmetric"))
	tlsPublic, tlsPrivate, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	certTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-local-service"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	certDER, e := x509.CreateCertificate(rand.Reader, certTemplate, certTemplate, tlsPublic, tlsPrivate)
	if e != nil {
		t.Fatal(e)
	}
	privateDER, e := x509.MarshalPKCS8PrivateKey(tlsPrivate)
	if e != nil {
		t.Fatal(e)
	}
	tlsDir := t.TempDir()
	certPath, keyPath := filepath.Join(tlsDir, "cert.pem"), filepath.Join(tlsDir, "key.pem")
	if e = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0600); e != nil {
		t.Fatal(e)
	}
	parsedCert, e := x509.ParseCertificate(certDER)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsedCert)
	edClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}
	edProcess := exec.Command(bin)
	edProcess.Env = []string{"GARDEN_TARGET_DSN=" + restrictedProductDSN, "GARDEN_PEOPLE_DSN=" + readonlyPeopleDSN, "GARDEN_DECISION_DSN=" + readonlyDecisionDSN, "GARDEN_ADMIN_PEOPLE_DSN=" + restrictedPeopleAdminDSN, "GARDEN_ADMIN_DECISION_DSN=" + restrictedDecisionAdminDSN, "GARDEN_OPERATIONAL_PROFILE=local-owner", "GARDEN_TLS_CERT_FILE=" + certPath, "GARDEN_TLS_KEY_FILE=" + keyPath, "GARDEN_TENANT=tenant.test", "GARDEN_LEDGER_ID=product", "GARDEN_ISSUER=test-issuer", "GARDEN_AUDIENCE=garden", "GARDEN_AUTH_ED25519_PUBLIC_BASE64=" + base64.StdEncoding.EncodeToString(publicKey), "GARDEN_AUTH_POLICY_ID=" + participantPolicyID, "GARDEN_BIND=127.0.0.1:0"}
	edPipe, e := edProcess.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	var edErr bytes.Buffer
	edProcess.Stderr = &edErr
	if e = edProcess.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if edProcess.ProcessState == nil {
			edProcess.Process.Kill()
			edProcess.Wait()
		}
	})
	edLine, e := bufio.NewReader(edPipe).ReadString('\n')
	if e != nil {
		edProcess.Wait()
		t.Fatalf("asymmetric Product startup: %v %s", e, edErr.String())
	}
	edURL := "https://" + strings.TrimSpace(strings.TrimPrefix(edLine, "listening "))
	if untrusted, err := http.DefaultClient.Get(edURL + "/v1/administration/credentials"); err == nil {
		untrusted.Body.Close()
		t.Fatal("untrusted local TLS identity accepted")
	}
	adminToken, e := auth.SignEd25519(principal, privateKey)
	if e != nil {
		t.Fatal(e)
	}
	adminCredential := map[string]interface{}{"id": "credential:admin-test", "subject": software.Subject, "participant": software.Participant, "issuer": software.Issuer, "audience": software.Audience, "scopes": software.Scopes, "effective_from": now.Add(-time.Minute), "effective_until": now.Add(5 * time.Minute)}
	adminRequest := func(token, action string) int {
		t.Helper()
		payload, err := json.Marshal(map[string]interface{}{"manager_grant": manager.ID, "target_ledger": "product", "action": action, "credential": adminCredential})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, edURL+"/v1/administration/credentials", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		response, err := edClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		return response.StatusCode
	}
	if adminRequest(asymmetricToken, "issue") != http.StatusForbidden {
		t.Fatal("participant could administer credentials")
	}
	if adminRequest(adminToken, "issue") != http.StatusOK {
		t.Fatal("authorised credential issuance failed")
	}
	credentialHead, err := people.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	if adminRequest(adminToken, "issue") == http.StatusOK {
		t.Fatal("duplicate credential issuance accepted")
	}
	if head, err := people.ResolveAsOf(context.Background(), domain.AsOf{}); err != nil || head != credentialHead {
		t.Fatal("duplicate credential changed authoritative history")
	}
	adminPrincipal := software
	adminPrincipal.CredentialID = "credential:admin-test"
	if err := governance.CheckCredential(context.Background(), people, adminPrincipal, "product", now); err != nil {
		t.Fatal(err)
	}
	if adminRequest(adminToken, "revoke") != http.StatusOK {
		t.Fatal("authorised credential revocation failed")
	}
	if err := governance.CheckCredential(context.Background(), people, adminPrincipal, "product", now); err == nil {
		t.Fatal("revoked credential accepted")
	}
	grantRequest := func(token, action string) int {
		t.Helper()
		grant := map[string]interface{}{"id": "grant:api-fixture", "subject": software.Participant, "permission": "routine", "target_ledger": "product", "effective_from": now.Add(-time.Minute), "effective_until": now.Add(3 * time.Minute), "target_resource": "product:p", "policy_version": productledger.RoutinePolicyVersion, "allowed_resources": []string{"job:j"}, "allowed_increments": []string{"F1"}}
		payload, err := json.Marshal(map[string]interface{}{"manager_grant": manager.ID, "action": action, "grant": grant})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, edURL+"/v1/administration/grants", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		response, err := edClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		return response.StatusCode
	}
	if grantRequest(asymmetricToken, "create") != http.StatusForbidden {
		t.Fatal("participant could administer grants")
	}
	if grantRequest(adminToken, "create") != http.StatusOK {
		t.Fatal("authorised grant creation failed")
	}
	readAuthority := func(token string) (int, string) {
		req, err := http.NewRequest(http.MethodGet, edURL+"/v1/administration/authority?manager_grant="+url.QueryEscape(manager.ID)+"&id="+url.QueryEscape("grant:api-fixture"), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		response, err := edClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var b bytes.Buffer
		_, _ = b.ReadFrom(response.Body)
		return response.StatusCode, b.String()
	}
	if code, _ := readAuthority(asymmetricToken); code != http.StatusForbidden {
		t.Fatal("participant read manager authority")
	}
	if code, body := readAuthority(adminToken); code != http.StatusOK || !strings.Contains(body, `"status":"active"`) {
		t.Fatal("manager could not reconcile active grant")
	}
	beforeDuplicate, err := people.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	if grantRequest(adminToken, "create") == http.StatusOK {
		t.Fatal("duplicate grant creation accepted")
	}
	afterDuplicate, err := people.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil || afterDuplicate != beforeDuplicate {
		t.Fatal("duplicate grant changed authoritative history")
	}
	if ok, err := governance.CheckGrant(context.Background(), people, "grant:api-fixture", software.Participant, "routine", "product", now); err != nil || !ok {
		t.Fatal("created grant unavailable")
	}
	if grantRequest(adminToken, "revoke") != http.StatusOK {
		t.Fatal("authorised grant revocation failed")
	}
	if code, body := readAuthority(adminToken); code != http.StatusOK || !strings.Contains(body, `"status":"revoked"`) {
		t.Fatal("manager could not reconcile revoked grant")
	}
	if ok, err := governance.CheckGrant(context.Background(), people, "grant:api-fixture", software.Participant, "routine", "product", time.Now().Add(time.Second)); err != nil || ok {
		t.Fatal("revoked grant still active")
	}
	edPost := func(token string) *http.Response {
		t.Helper()
		b, err := json.Marshal(map[string]string{"plan_id": edPlan.ID, "plan_hash": edPlan.Hash, "approval_id": "standing:" + routine.ID})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, edURL+"/v1/ledgers/product/apply", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response, err := edClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	forgedResponse := edPost(fixtureToken(t, software, publicKey))
	if forgedResponse.StatusCode != http.StatusForbidden {
		forgedResponse.Body.Close()
		t.Fatal("public-key HMAC forgery accepted")
	}
	forgedResponse.Body.Close()
	edResponse := edPost(asymmetricToken)
	var edOperation domain.Operation
	if edResponse.StatusCode != http.StatusOK || json.NewDecoder(edResponse.Body).Decode(&edOperation) != nil {
		edResponse.Body.Close()
		t.Fatalf("asymmetric standing apply failed: %d", edResponse.StatusCode)
	}
	edResponse.Body.Close()
	if edOperation.Authorization == nil || edOperation.Authorization.CredentialID != credential.ID {
		t.Fatal("credential provenance missing")
	}
	executionGrant := governance.Grant{ID: "grant:api-execute", Subject: software.Participant, Permission: "execute", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(4 * time.Minute)}
	if _, err = governance.ManageGrant(ctx, people, "tenant.test", manager.ID, "create", executionGrant, time.Now); err != nil {
		t.Fatal(err)
	}
	approvedPlan := planRoutine(node("work:api-approved", "Approved", "work-item"), link("link:api-approved", "job:j", "work:api-approved"))
	approvalPayload, err := json.Marshal(map[string]interface{}{"approval_grant": "grant:approve", "target_ledger": "product", "decision_id": "decision:api-approved", "plan_id": approvedPlan.ID, "plan_hash": approvedPlan.Hash, "executor": software.Participant, "execution_grant": executionGrant.ID, "expires": time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	approvalRequest := func(token string) int {
		req, err := http.NewRequest(http.MethodPost, edURL+"/v1/administration/approvals", bytes.NewReader(approvalPayload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		response, err := edClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		return response.StatusCode
	}
	if approvalRequest(asymmetricToken) != http.StatusForbidden {
		t.Fatal("participant approved its own plan")
	}
	if approvalRequest(adminToken) != http.StatusOK {
		t.Fatal("authorised approval not recorded")
	}
	approvalRead := func(token string) (int, string) {
		req, err := http.NewRequest(http.MethodGet, edURL+"/v1/administration/approval?approval_grant=grant%3Aapprove&id=decision%3Aapi-approved", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		response, err := edClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var body bytes.Buffer
		_, _ = body.ReadFrom(response.Body)
		return response.StatusCode, body.String()
	}
	if code, _ := approvalRead(asymmetricToken); code != http.StatusForbidden {
		t.Fatal("participant read restricted approval")
	}
	if code, body := approvalRead(adminToken); code != http.StatusOK || !strings.Contains(body, approvedPlan.Hash) {
		t.Fatal("owner could not reconcile approval")
	}
	applyPayload, err := json.Marshal(map[string]string{"plan_id": approvedPlan.ID, "plan_hash": approvedPlan.Hash, "approval_id": "decision:api-approved"})
	if err != nil {
		t.Fatal(err)
	}
	applyRequest, err := http.NewRequest(http.MethodPost, edURL+"/v1/ledgers/product/apply", bytes.NewReader(applyPayload))
	if err != nil {
		t.Fatal(err)
	}
	applyRequest.Header.Set("Authorization", "Bearer "+asymmetricToken)
	approvedResponse, err := edClient.Do(applyRequest)
	if err != nil {
		t.Fatal(err)
	}
	approvedResponse.Body.Close()
	if approvedResponse.StatusCode != http.StatusOK {
		t.Fatalf("approved effect failed: %d", approvedResponse.StatusCode)
	}
	// Renew as a new credential fact, then revoke the original. A previously
	// authenticated context must also fail at the effect boundary.
	renewed := credential
	renewed.ID = "credential:software-two"
	if _, e = governance.ManageCredential(ctx, people, "tenant.test", manager.ID, "product", "issue", renewed, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	renewedPrincipal := software
	renewedPrincipal.CredentialID = renewed.ID
	renewedToken, e := auth.SignEd25519(renewedPrincipal, privateKey)
	if e != nil {
		t.Fatal(e)
	}
	staleCredentialPlan := planRoutine(node("work:stale-credential", "Stale", "work-item"), link("link:stale-credential", "job:j", "work:stale-credential"))
	if _, e = governance.ManageCredential(ctx, people, "tenant.test", manager.ID, "product", "revoke", credential, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	checkedGate := gate
	checkedGate.CheckCredential = checkCredential
	checkedSvc := kernel.NewServiceWithValidators(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), checkedGate.Authorize, map[string]kernel.ValidateEffect{productledger.ValidatorID: productledger.ValidateEffect})
	if _, e = checkedSvc.Apply(priorAuthenticated, kernel.ApplyRequest{ActorID: software.Participant, PlanID: staleCredentialPlan.ID, PlanHash: staleCredentialPlan.Hash, ResolutionID: "standing:" + routine.ID}); e == nil {
		t.Fatal("previously authenticated revoked credential applied")
	}
	edRead := func(token string) int {
		req, err := http.NewRequest(http.MethodGet, edURL+"/v1/ledgers/product/node?id=product:p", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		response, err := edClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		return response.StatusCode
	}
	overScoped := renewedPrincipal
	overScoped.Scopes = append(append([]string{}, renewedPrincipal.Scopes...), "people.grant")
	overScopedToken, e := auth.SignEd25519(overScoped, privateKey)
	if e != nil {
		t.Fatal(e)
	}
	if edRead(overScopedToken) != http.StatusForbidden {
		t.Fatal("credential with extra signed scope accepted")
	}
	if edRead(asymmetricToken) != http.StatusForbidden {
		t.Fatal("revoked credential remained usable")
	}
	if edRead(renewedToken) != http.StatusOK {
		t.Fatal("renewed credential was not usable")
	}
	participantPub, participantPrivate, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	keyBinding := credential
	keyBinding.ID = "credential:participant-key"
	keyBinding.ParticipantPublicKey = base64.StdEncoding.EncodeToString(participantPub)
	participantKey, e := auth.NormalizeParticipantPublicKey(auth.ParticipantAlgorithmEd25519, participantPub)
	if e != nil {
		t.Fatal(e)
	}
	keyBinding.ParticipantKeyAlgorithm = participantKey.Algorithm
	keyBinding.ParticipantKeyFingerprint = participantKey.Fingerprint
	if _, e = governance.ManageCredential(ctx, people, "tenant.test", manager.ID, "product", "issue", keyBinding, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	proof := software
	proof.CredentialID = keyBinding.ID
	proof.KeyAlgorithm = participantKey.Algorithm
	proof.KeyFingerprint = participantKey.Fingerprint
	proof.IssuedAt, proof.ExpiresAt = now.Unix(), now.Add(4*time.Minute).Unix()
	if e = governance.CheckCredential(context.Background(), people, proof, "product", now.Add(3*time.Minute)); e != nil {
		t.Fatal("current proof denied")
	}
	if e = governance.CheckCredential(context.Background(), people, proof, "product", now.Add(4*time.Minute)); e == nil {
		t.Fatal("expired proof remained valid at effect boundary")
	}
	makeParticipantProof := func(pr auth.Principal, signingKey ed25519.PrivateKey) string {
		t.Helper()
		response, err := edClient.Get(edURL + "/v1/auth/participant-challenge")
		if err != nil {
			t.Fatal(err)
		}
		var challenge struct {
			Challenge string `json:"challenge"`
		}
		if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&challenge) != nil {
			response.Body.Close()
			t.Fatal("participant challenge unavailable")
		}
		response.Body.Close()
		pr.Challenge = challenge.Challenge
		token, err := auth.SignEd25519(pr, signingKey)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	participantProof := makeParticipantProof(proof, participantPrivate)
	if edRead(participantProof) != http.StatusOK {
		t.Fatal("owner-bound participant proof rejected")
	}
	if edRead(participantProof) != http.StatusForbidden {
		t.Fatal("replayed participant proof accepted")
	}
	postProof := func(endpoint string, payload interface{}) []byte {
		t.Helper()
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, edURL+endpoint, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+makeParticipantProof(proof, participantPrivate))
		req.Header.Set("Content-Type", "application/json")
		response, err := edClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("participant proof effect failed: %d", response.StatusCode)
		}
		return data
	}
	var proofPlan domain.Plan
	proofPlanBody := postProof("/v1/ledgers/product/plan", map[string]interface{}{"intents": []domain.Intent{node("work:key-proof", "Key proof", "work-item"), link("link:key-proof", "job:j", "work:key-proof")}})
	if json.Unmarshal(proofPlanBody, &proofPlan) != nil || proofPlan.ID == "" {
		t.Fatal("participant proof plan unavailable")
	}
	var proofOperation domain.Operation
	proofEffect := postProof("/v1/ledgers/product/apply", map[string]string{"plan_id": proofPlan.ID, "plan_hash": proofPlan.Hash, "approval_id": "standing:" + routine.ID})
	if json.Unmarshal(proofEffect, &proofOperation) != nil || proofOperation.Authorization == nil || proofOperation.Authorization.Reference != routine.ID || proofOperation.Authorization.CredentialID != keyBinding.ID {
		t.Fatal("participant proof effect provenance missing")
	}
	proofDir := t.TempDir()
	helperPath := filepath.Join(proofDir, "garden-participant-key")
	helperBuild := exec.Command("go", "build", "-o", helperPath, "./cmd/garden-participant-key")
	helperBuild.Dir = "../.."
	if output, e := helperBuild.CombinedOutput(); e != nil {
		t.Fatalf("participant proof helper build: %v %s", e, output)
	}
	proofKey := filepath.Join(proofDir, "participant.key")
	if e = os.WriteFile(proofKey, []byte(base64.StdEncoding.EncodeToString(participantPrivate)), 0600); e != nil {
		t.Fatal(e)
	}
	proofBinding := filepath.Join(proofDir, "binding.json")
	bindingJSON, _ := json.Marshal(map[string]interface{}{"credential_id": keyBinding.ID, "subject": proof.Subject, "participant": proof.Participant, "tenant": proof.Tenant, "issuer": proof.Issuer, "audience": proof.Audience, "scopes": proof.Scopes, "effective_until": keyBinding.EffectiveUntil.Unix(), "algorithm": participantKey.Algorithm, "fingerprint": participantKey.Fingerprint})
	if e = os.WriteFile(proofBinding, bindingJSON, 0600); e != nil {
		t.Fatal(e)
	}
	cliProofBuild := exec.Command("npm", "run", "build")
	cliProofBuild.Dir = "../../components/registry"
	if output, e := cliProofBuild.CombinedOutput(); e != nil {
		t.Fatalf("participant CLI build: %v %s", e, output)
	}
	proofCLI := exec.Command("node", "dist/domains/product/cli.js", "tree", "product:p")
	proofCLI.Dir = "../../components/registry"
	proofCLI.Env = append(os.Environ(), "GARDEN_PARTICIPANT_PROOF_COMMAND="+helperPath, "GARDEN_PARTICIPANT_KEY="+proofKey, "GARDEN_PARTICIPANT_BINDING="+proofBinding, "GARDEN_TENANT=tenant.test", "GARDEN_PRODUCT_API="+edURL, "NODE_EXTRA_CA_CERTS="+certPath)
	if output, e := proofCLI.CombinedOutput(); e != nil {
		t.Fatalf("participant CLI key proof failed: %v %s", e, output)
	}
	forged := proof
	forged.Participant = "person:owner"
	forgedProof := makeParticipantProof(forged, participantPrivate)
	if edRead(forgedProof) != http.StatusForbidden {
		t.Fatal("participant proof impersonation accepted")
	}
	if _, e = governance.ManageCredential(ctx, people, "tenant.test", manager.ID, "product", "revoke", keyBinding, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	if edRead(makeParticipantProof(proof, participantPrivate)) != http.StatusForbidden {
		t.Fatal("revoked participant key accepted")
	}
	if e = edProcess.Process.Signal(syscall.SIGTERM); e != nil {
		t.Fatal(e)
	}
	if e = edProcess.Wait(); e != nil {
		t.Fatalf("asymmetric Product shutdown: %v %s", e, edErr.String())
	}
	// The same participant can inspect, plan, apply and read history through
	// the actual CLI over the authenticated HTTP boundary.
	cliBuild := exec.Command("npm", "run", "build")
	cliBuild.Dir = "../../components/registry"
	if output, e := cliBuild.CombinedOutput(); e != nil {
		t.Fatalf("participant CLI build: %v %s", e, output)
	}
	cli := func(input []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.Command("node", append([]string{"dist/domains/product/cli.js"}, args...)...)
		cmd.Dir = "../../components/registry"
		cmd.Env = append(os.Environ(), "GARDEN_PARTICIPANT_TOKEN="+softwareToken, "GARDEN_TENANT=tenant.test", "GARDEN_PRODUCT_API="+server.URL)
		if input != nil {
			cmd.Stdin = bytes.NewReader(input)
		}
		output, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("participant CLI %v: %v %s", args, e, output)
		}
		return output
	}
	var tree struct {
		Position int64 `json:"position"`
	}
	if e = json.Unmarshal(cli(nil, "tree", "product:p"), &tree); e != nil || tree.Position == 0 {
		t.Fatalf("participant CLI tree: %v", e)
	}
	cliInput, e := json.Marshal(map[string]interface{}{"intents": []domain.Intent{node("work:cli", "CLI item", "work-item"), link("link:cli", "job:j", "work:cli")}})
	if e != nil {
		t.Fatal(e)
	}
	var cliPlan domain.Plan
	if e = json.Unmarshal(cli(cliInput, "plan"), &cliPlan); e != nil || cliPlan.ID == "" {
		t.Fatalf("participant CLI plan: %v", e)
	}
	var cliOp domain.Operation
	if e = json.Unmarshal(cli(nil, "apply", cliPlan.ID, cliPlan.Hash, "standing:"+routine.ID), &cliOp); e != nil || cliOp.Authorization == nil || cliOp.Authorization.Reference != routine.ID {
		t.Fatalf("participant CLI apply: %+v %v", cliOp, e)
	}
	var cliHistory domain.Operation
	if e = json.Unmarshal(cli(nil, "history", cliPlan.ID), &cliHistory); e != nil || cliHistory.ID != cliOp.ID {
		t.Fatalf("participant CLI history: %v", e)
	}
	// Demonstrate a real development artifact and a freshly executed local
	// verification result, within a disposable synthetic Product tree.
	gitRevision := exec.Command("git", "rev-parse", "--verify", "HEAD")
	gitRevision.Dir = "../.."
	revisionBytes, e := gitRevision.Output()
	if e != nil {
		t.Fatal("repository revision unavailable")
	}
	revision := strings.TrimSpace(string(revisionBytes))
	if len(revision) != 40 {
		t.Fatal("unexpected repository revision")
	}
	verification := exec.Command("go", "test", "-count=1", "./internal/productledger")
	verification.Dir = "../.."
	verificationOutput, e := verification.CombinedOutput()
	if e != nil {
		t.Fatalf("local verification failed: %v %s", e, verificationOutput)
	}
	verificationPath := filepath.Join(t.TempDir(), "verification.log")
	if e = os.WriteFile(verificationPath, verificationOutput, 0600); e != nil {
		t.Fatal(e)
	}
	verificationURL := (&url.URL{Scheme: "file", Path: verificationPath}).String()
	cliCompleteMeta := meta("work-item")
	cliCompleteMeta["data"].(map[string]interface{})["status"] = "complete"
	cliCompleteInput, e := json.Marshal(map[string]interface{}{"intents": []domain.Intent{
		{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:cli", "title": "CLI item", "meta": cliCompleteMeta}},
		{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "evidence:cli-commit", "node_id": "work:cli", "content_ref": "urn:git:sha1:" + revision, "meta": map[string]interface{}{"title": "Repository commit", "relationship": "evidence"}}},
		{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "evidence:cli-test", "node_id": "work:cli", "content_ref": verificationURL, "meta": map[string]interface{}{"title": "Local Product validator test output", "relationship": "evidence"}}},
	}})
	if e != nil {
		t.Fatal(e)
	}
	var cliCompletePlan domain.Plan
	if e = json.Unmarshal(cli(cliCompleteInput, "plan"), &cliCompletePlan); e != nil || cliCompletePlan.ID == "" {
		t.Fatalf("CLI completion plan: %v", e)
	}
	var cliCompleteOp domain.Operation
	if e = json.Unmarshal(cli(nil, "apply", cliCompletePlan.ID, cliCompletePlan.Hash, "standing:"+routine.ID), &cliCompleteOp); e != nil || cliCompleteOp.Authorization == nil {
		t.Fatalf("CLI evidenced completion: %v", e)
	}
	verifyTx, e := product.OpenTx(ctx)
	if e != nil {
		t.Fatal(e)
	}
	actualEvidence, e := verifyTx.GetMaterialsForNode(ctx, "work:cli", cliCompleteOp.Seq)
	verifyTx.Rollback()
	if e != nil || len(actualEvidence) != 2 {
		t.Fatalf("CLI evidence not retained: %v", e)
	}
	applyRoutine(planRoutine(complete), routine.ID, false)
	routineEvidence := domain.Intent{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "standing:evidence", "node_id": "work:w", "content_ref": "https://example.invalid/standing", "meta": map[string]interface{}{"title": "Verification", "relationship": "evidence"}}}
	applyRoutine(planRoutine(complete, routineEvidence), routine.ID, true)
	mixed := planRoutine(node("work:forbidden", "Other", "work-item"), link("link:forbidden", "job:import-fixture", "work:forbidden"))
	applyRoutine(mixed, routine.ID, false)
	mixedEffects := planRoutine(node("work:mixed-allowed", "Allowed", "work-item"), link("link:mixed-allowed", "job:j", "work:mixed-allowed"), domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "product:p", "title": "Product", "meta": meta("product")}})
	applyRoutine(mixedEffects, routine.ID, false)
	outsideIncrement := meta("work-item")
	outsideIncrement["data"].(map[string]interface{})["snapshotMetadata"] = map[string]interface{}{"increment": "F2"}
	applyRoutine(planRoutine(domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "work:outside-increment", "title": "Outside", "meta": outsideIncrement}}, link("link:outside-increment", "job:j", "work:outside-increment")), routine.ID, false)
	applyRoutine(planRoutine(domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:w", "title": "Amended", "meta": changedAcceptance}}), routine.ID, false)
	applyRoutine(planRoutine(domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "product:p", "title": "Product", "meta": meta("product")}}), routine.ID, false)
	applyRoutine(planRoutine(domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:w", "title": "Amended", "meta": changedScope}}), routine.ID, false)
	// A reviewed exact before/after description digest can be added to the
	// existing grant; arbitrary description or acceptance changes remain denied.
	exactMeta := meta("work-item")
	exactData := exactMeta["data"].(map[string]interface{})
	exactData["description"] = "Bounded change, clarified"
	exactData["status"] = "complete"
	exactPlan := planRoutine(domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "work:w", "title": "Amended", "meta": exactMeta}})
	applyRoutine(exactPlan, routine.ID, false)
	edits := []governance.DescriptionEdit{{WorkID: "work:w", FromSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("Bounded change"))), ToSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("Bounded change, clarified")))}}
	amendGrant.DescriptionEdits = edits
	if _, e = governance.ManageGrant(softwareCtx, people, "tenant.test", manager.ID, "amend", amendGrant, func() time.Time { return now }); e == nil {
		t.Fatal("software participant widened description authority")
	}
	if _, e = governance.ManageGrant(ctx, people, "tenant.test", manager.ID, "amend", amendGrant, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	applyRoutine(exactPlan, routine.ID, true)
	if _, e = governance.RevokeGrant(ctx, people, "tenant.test", routine.ID, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	applyRoutine(planRoutine(node("work:revoked-routine", "Revoked", "work-item"), link("link:revoked-routine", "job:j", "work:revoked-routine")), routine.ID, false)
	expiring := routine
	expiring.ID = "grant:expiring-routine"
	expiring.EffectiveUntil = now.Add(time.Second)
	if _, e = governance.CreateGrant(ctx, people, "tenant.test", expiring, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	expiredPlan := planRoutine(node("work:expired-routine", "Expired", "work-item"), link("link:expired-routine", "job:j", "work:expired-routine"))
	now = now.Add(2 * time.Second)
	applyRoutine(expiredPlan, expiring.ID, false)
	recoveryGrant := routine
	recoveryGrant.ID = "grant:restore-routine"
	recoveryGrant.EffectiveFrom = now.Add(-time.Second)
	recoveryGrant.EffectiveUntil = now.Add(2 * time.Minute)
	if _, e = governance.CreateGrant(ctx, people, "tenant.test", recoveryGrant, func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	verifyIsolatedGovernedRecovery(t, productDB, productDSN, pd, dd, renewedToken, publicKey, recoveryGrant.ID, now)
	verifyIsolatedProductBackup(t, productDB, productDSN, first.Seq, second.Seq)
	// Exercise the transition through durable People and Decision authorities.
	productV2 := productledger.VersionValidatorID
	upgradeProduct := kernel.NewServiceWithValidators(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize, map[string]kernel.ValidateEffect{productledger.ValidatorID: productledger.ValidateEffect, productV2: productledger.ValidateVersionedEffect})
	versionPlan, e := upgradeProduct.Plan(ctx, kernel.PlanRequest{ActorID: principal.Participant, Intents: []domain.Intent{{Kind: domain.IntentActivateValidator, Payload: map[string]interface{}{"from": productledger.ValidatorID, "to": productV2}}}})
	if e != nil {
		t.Fatal(e)
	}
	versionRequest := kernel.ApplyRequest{ActorID: principal.Participant, PlanID: versionPlan.ID, PlanHash: versionPlan.Hash, ResolutionID: "approval:validator-upgrade"}
	if _, e = upgradeProduct.Apply(ctx, versionRequest); e == nil {
		t.Fatal("unapproved Product validator transition accepted")
	}
	if _, e = governance.Approve(ctx, people, decisions, "tenant.test", "grant:approve", "product", versionRequest.ResolutionID, versionPlan.ID, versionPlan.Hash, principal.Participant, "grant:execute", now.Add(time.Minute), func() time.Time { return now }); e != nil {
		t.Fatal(e)
	}
	versionOp, e := upgradeProduct.Apply(ctx, versionRequest)
	if e != nil || versionOp.ValidatorID != productledger.ValidatorID || versionOp.Authorization == nil || versionOp.Authorization.Kind != "approval" {
		t.Fatalf("governed Product transition: %v", e)
	}
	startupCtx, cancelStartup := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelStartup()
	updatedProcess := exec.CommandContext(startupCtx, bin)
	updatedProcess.Env = append(os.Environ(), "GARDEN_TARGET_DSN="+productDSN, "GARDEN_PEOPLE_DSN="+pd, "GARDEN_DECISION_DSN="+dd, "GARDEN_TENANT=tenant.test", "GARDEN_LEDGER_ID=product", "GARDEN_ISSUER=test-issuer", "GARDEN_AUDIENCE=garden", "GARDEN_AUTH_KEY_BASE64="+base64.StdEncoding.EncodeToString(key), "GARDEN_BIND=127.0.0.1:0")
	stdout, e := updatedProcess.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = updatedProcess.Start(); e != nil {
		t.Fatal(e)
	}
	line, e = bufio.NewReader(stdout).ReadString('\n')
	if e != nil || !strings.Contains(line, "127.0.0.1:") {
		updatedProcess.Process.Kill()
		updatedProcess.Wait()
		t.Fatalf("updated Product service startup: %v %s", e, line)
	}
	updatedProcess.Process.Kill()
	updatedProcess.Wait()

	svc = upgradeProduct
	versionMeta := func(kind string, data map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"ledger_id": "product", "resource_type": kind, "schema_version": "1.0.0", "data": data}
	}
	versionNodes := []domain.Intent{
		{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "version:product-1", "title": "Product version 1", "meta": versionMeta("product-version", map[string]interface{}{"description": "Current implementation"})}},
		{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "version:tree-1", "title": "Tree version 1", "meta": versionMeta("product-tree-version", map[string]interface{}{"description": "Current structure", "basisPosition": versionOp.Seq})}},
		link("link:product-version-1", "product:p", "version:product-1"),
		link("link:tree-version-1", "product:p", "version:tree-1"),
	}
	versionNodes[2].Payload["type"] = "has-version"
	versionNodes[3].Payload["type"] = "has-version"
	createdVersions := apply("approval:versions", versionNodes...)
	if createdVersions.ValidatorID != productV2 {
		t.Fatal("versions did not use v2")
	}
	productOnly := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "version:product-2", "title": "Product version 2", "meta": versionMeta("product-version", map[string]interface{}{"description": "Changed implementation"})}}
	productOnlyLink := link("link:product-version-2", "product:p", "version:product-2")
	productOnlyLink.Payload["type"] = "has-version"
	apply("approval:product-version-only", productOnly, productOnlyLink)
	rejectVersion := func(approval string, intents ...domain.Intent) {
		p, err := svc.Plan(ctx, kernel.PlanRequest{ActorID: principal.Participant, Intents: intents})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = governance.Approve(ctx, people, decisions, "tenant.test", "grant:approve", "product", approval, p.ID, p.Hash, principal.Participant, "grant:execute", now.Add(time.Minute), func() time.Time { return now }); err != nil {
			t.Fatal(err)
		}
		if _, err = svc.Apply(ctx, kernel.ApplyRequest{ActorID: principal.Participant, PlanID: p.ID, PlanHash: p.Hash, ResolutionID: approval}); err == nil {
			t.Fatal("invalid version change accepted")
		}
	}
	rejectVersion("approval:immutable-version", domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": "version:product-1", "title": "Changed", "meta": versionMeta("product-version", map[string]interface{}{"description": "Changed"})}})
	badNode := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "version:future", "title": "Future", "meta": versionMeta("product-tree-version", map[string]interface{}{"description": "Future", "basisPosition": createdVersions.Seq + 100})}}
	badLink := link("link:future", "product:p", "version:future")
	badLink.Payload["type"] = "has-version"
	rejectVersion("approval:future-version", badNode, badLink)
	orphan := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "version:orphan", "title": "Orphan", "meta": versionMeta("product-version", map[string]interface{}{"description": "Missing Product"})}}
	rejectVersion("approval:orphan-version", orphan)
	wrongKind := link("link:wrong-version", "job:j", "version:product-1")
	wrongKind.Payload["type"] = "has-version"
	rejectVersion("approval:wrong-version-parent", wrongKind)
	selectionSvc := kernel.NewServiceWithValidators(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize, map[string]kernel.ValidateEffect{productledger.ValidatorID: productledger.ValidateEffect, productV2: productledger.ValidateVersionedEffect, productledger.SelectedVersionValidatorID: productledger.ValidateSelectedVersionEffect})
	selectionTransition, err := selectionSvc.Plan(ctx, kernel.PlanRequest{ActorID: principal.Participant, Intents: []domain.Intent{{Kind: domain.IntentActivateValidator, Payload: map[string]interface{}{"from": productV2, "to": productledger.SelectedVersionValidatorID}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = governance.Approve(ctx, people, decisions, "tenant.test", "grant:approve", "product", "approval:version-selection-validator", selectionTransition.ID, selectionTransition.Hash, principal.Participant, "grant:execute", now.Add(time.Minute), func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	if _, err = selectionSvc.Apply(ctx, kernel.ApplyRequest{ActorID: principal.Participant, PlanID: selectionTransition.ID, PlanHash: selectionTransition.Hash, ResolutionID: "approval:version-selection-validator"}); err != nil {
		t.Fatal(err)
	}
	svc = selectionSvc
	productSelection := link("selection:product", "product:p", "version:product-1")
	productSelection.Payload["type"] = "selected-product-version"
	treeSelection := link("selection:tree", "product:p", "version:tree-1")
	treeSelection.Payload["type"] = "selected-tree-version"
	initialSelection := apply("approval:initial-version-selection", productSelection, treeSelection)
	amendSelection := domain.Intent{Kind: domain.IntentAmendLink, Payload: map[string]interface{}{"link_id": "selection:product", "from_node_id": "product:p", "to_node_id": "version:product-2", "type": "selected-product-version"}}
	apply("approval:change-version-selection", amendSelection)
	duplicateSelection := link("selection:duplicate", "product:p", "version:product-1")
	duplicateSelection.Payload["type"] = "selected-product-version"
	rejectVersion("approval:duplicate-version-selection", duplicateSelection)
	wrongSelection := link("selection:wrong-kind", "product:p", "version:tree-1")
	wrongSelection.Payload["type"] = "selected-product-version"
	rejectVersion("approval:wrong-version-selection", wrongSelection)
	foreignSelection := link("selection:foreign", "product:import-fixture", "version:product-1")
	foreignSelection.Payload["type"] = "selected-product-version"
	rejectVersion("approval:foreign-version-selection", foreignSelection)
	versionExport := exec.Command("npm", "test", "--", "--run", "src/domains/product/version-export-live.test.ts")
	versionExport.Dir = "../../components/registry"
	versionExport.Env = append(os.Environ(), "GA_VERSION_API="+server.URL, "GA_VERSION_TOKEN="+fixtureToken(t, principal, key), fmt.Sprintf("GA_SELECTION_FIRST=%d", initialSelection.Seq))
	if output, err := versionExport.CombinedOutput(); err != nil {
		t.Fatalf("version export: %v %s", err, output)
	}
	buildCLI := exec.Command("npm", "run", "build")
	buildCLI.Dir = "../../components/registry"
	if output, err := buildCLI.CombinedOutput(); err != nil {
		t.Fatalf("build participant CLI: %v %s", err, output)
	}
	versionCLI := exec.Command("node", "dist/domains/product/cli.js", "tree-version", "product:p", "version:tree-1")
	versionCLI.Dir = "../../components/registry"
	versionCLI.Env = append(os.Environ(), "GARDEN_PRODUCT_API="+server.URL, "GARDEN_TENANT=tenant.test", "GARDEN_PARTICIPANT_TOKEN="+fixtureToken(t, principal, key))
	cliOutput, err := versionCLI.Output()
	if err != nil {
		t.Fatalf("participant Tree Version CLI: %v", err)
	}
	var cliResult struct {
		Position int64 `json:"position"`
		Version  struct {
			ID string `json:"id"`
		} `json:"version"`
	}
	if err = json.Unmarshal(cliOutput, &cliResult); err != nil || cliResult.Position != versionOp.Seq || cliResult.Version.ID != "version:tree-1" {
		t.Fatalf("participant Tree Version result: %+v %v", cliResult, err)
	}
	auditPrincipal := principal
	auditPrincipal.Scopes = []string{"ledger.audit-identities:product"}
	auditCLI := exec.Command("node", "dist/domains/product/cli.js", "identity-audit")
	auditCLI.Dir = "../../components/registry"
	auditCLI.Env = append(os.Environ(), "GARDEN_PRODUCT_API="+server.URL, "GARDEN_TENANT=tenant.test", "GARDEN_PARTICIPANT_TOKEN="+fixtureToken(t, auditPrincipal, key))
	auditCLI.Stdin = strings.NewReader(`{"candidates":[{"kind":"node","id":"product:p"},{"kind":"node","id":"product:not-used"}]}`)
	auditOutput, err := auditCLI.Output()
	if err != nil {
		t.Fatalf("participant identity audit CLI: %v", err)
	}
	var cliAudit struct {
		Entries []store.IdentityAuditEntry `json:"entries"`
	}
	if err = json.Unmarshal(auditOutput, &cliAudit); err != nil || len(cliAudit.Entries) != 2 || !cliAudit.Entries[0].SeenInHistory || cliAudit.Entries[1].SeenInHistory {
		t.Fatalf("participant identity audit result: %+v %v", cliAudit, err)
	}
	var proposed []domain.Intent
	for i := 0; i < 513; i++ {
		identity := fmt.Sprintf("unused:audit-%d", i)
		if i == 0 {
			identity = "product:p"
		}
		proposed = append(proposed, domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": identity}})
	}
	encodedProposed, err := json.Marshal(proposed)
	if err != nil {
		t.Fatal(err)
	}
	planAuditCLI := exec.Command("node", "dist/domains/product/cli.js", "identity-audit-plan")
	planAuditCLI.Dir = "../../components/registry"
	planAuditCLI.Env = append(os.Environ(), "GARDEN_PRODUCT_API="+server.URL, "GARDEN_TENANT=tenant.test", "GARDEN_PARTICIPANT_TOKEN="+fixtureToken(t, auditPrincipal, key))
	planAuditCLI.Stdin = bytes.NewReader(encodedProposed)
	planAuditOutput, err := planAuditCLI.Output()
	if err != nil {
		t.Fatalf("participant multi-batch identity audit CLI: %v", err)
	}
	if err = json.Unmarshal(planAuditOutput, &cliAudit); err != nil || len(cliAudit.Entries) != 513 || !cliAudit.Entries[0].SeenInHistory || cliAudit.Entries[512].SeenInHistory {
		t.Fatalf("multi-batch identity audit: %d %v", len(cliAudit.Entries), err)
	}
	// Staging is separate from Ledger authority; only an associated Material
	// can be retrieved through the participant read interface.
	stageRequest := func(token string) *http.Response {
		r, e := http.NewRequest(http.MethodPost, server.URL+"/v1/ledgers/product/material-stage", strings.NewReader("synthetic recoverable evidence"))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		response, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		return response
	}
	deniedStage := stageRequest(fixtureToken(t, principal, key))
	if deniedStage.StatusCode != http.StatusForbidden {
		t.Fatalf("ordinary credential staged Material: %d", deniedStage.StatusCode)
	}
	deniedStage.Body.Close()
	stager := principal
	stager.Scopes = []string{"ledger.stage-material:product"}
	staged := stageRequest(fixtureToken(t, stager, key))
	var blob struct {
		ContentRef string `json:"contentRef"`
		Hash       string `json:"hash"`
		ByteSize   int64  `json:"byteSize"`
	}
	if staged.StatusCode != http.StatusOK || json.NewDecoder(staged.Body).Decode(&blob) != nil {
		t.Fatalf("material stage failed: %d", staged.StatusCode)
	}
	staged.Body.Close()
	materialFile := filepath.Join(t.TempDir(), "evidence.txt")
	if err := os.WriteFile(materialFile, []byte("synthetic recoverable evidence"), 0600); err != nil {
		t.Fatal(err)
	}
	stageCLI := exec.Command("node", "dist/domains/product/cli.js", "material-stage", materialFile)
	stageCLI.Dir = "../../components/registry"
	stageCLI.Env = append(os.Environ(), "GARDEN_PRODUCT_API="+server.URL, "GARDEN_TENANT=tenant.test", "GARDEN_PARTICIPANT_TOKEN="+fixtureToken(t, stager, key))
	stagedCLIOutput, e := stageCLI.Output()
	if e != nil {
		t.Fatalf("material staging CLI: %v", e)
	}
	var stagedCLI struct {
		Hash string `json:"hash"`
	}
	if e = json.Unmarshal(stagedCLIOutput, &stagedCLI); e != nil || stagedCLI.Hash != blob.Hash {
		t.Fatalf("material staging CLI receipt: %v", e)
	}
	readBlob := func() *http.Response {
		r, e := http.NewRequest(http.MethodGet, server.URL+"/v1/ledgers/product/material-content?id=evidence:recoverable", nil)
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Authorization", "Bearer "+fixtureToken(t, principal, key))
		response, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		return response
	}
	unassociated := readBlob()
	if unassociated.StatusCode == http.StatusOK {
		t.Fatal("unassociated staged blob disclosed")
	}
	unassociated.Body.Close()
	apply("approval:recoverable-evidence", domain.Intent{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "evidence:recoverable", "node_id": "work:w", "content_ref": blob.ContentRef, "hash": blob.Hash, "byte_size": float64(blob.ByteSize), "media_type": "text/plain", "meta": map[string]interface{}{"title": "Recoverable synthetic evidence"}}})
	associated := readBlob()
	recoveredBytes, e := io.ReadAll(associated.Body)
	associated.Body.Close()
	if e != nil || associated.StatusCode != http.StatusOK || string(recoveredBytes) != "synthetic recoverable evidence" {
		t.Fatalf("material read failed: %d %v", associated.StatusCode, e)
	}
	readCLI := exec.Command("node", "dist/domains/product/cli.js", "material-content", "evidence:recoverable")
	readCLI.Dir = "../../components/registry"
	readCLI.Env = append(os.Environ(), "GARDEN_PRODUCT_API="+server.URL, "GARDEN_TENANT=tenant.test", "GARDEN_PARTICIPANT_TOKEN="+fixtureToken(t, principal, key))
	cliMaterial, e := readCLI.Output()
	if e != nil || string(cliMaterial) != "synthetic recoverable evidence" {
		t.Fatalf("material retrieval CLI: %v", e)
	}
	outagePlan := planRoutine(node("work:authority-outage", "Outage", "work-item"), link("link:authority-outage", "job:j", "work:authority-outage"))
	if e = people.Close(); e != nil {
		t.Fatal(e)
	}
	applyRoutine(outagePlan, recoveryGrant.ID, false)
}

// The binding mechanism is Ledger-neutral: the Kernel only knows the
// versioned validator identity, never the specialised domain's rules.
func TestBoundLedgerRequiresRegisteredDomainValidator(t *testing.T) {
	db, dsn := database(t)
	st, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	key := []byte("0123456789abcdef0123456789abcdef")
	verifier := auth.Verifier{Key: key, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}
	principal := auth.Principal{Subject: "service:test", Participant: "person:owner", Tenant: "tenant.test", Issuer: "issuer", Audience: "garden", Scopes: []string{"garden.genesis", "ledger.apply"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	ctx, err := verifier.Authenticate(context.Background(), fixtureToken(t, principal, key), "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	id := ledgeridentity.Identity{Tenant: "tenant.test", Ledger: "other", Validator: "example.other.v1"}
	if err := ledgeridentity.BindNew(ctx, st, id, now); err != nil {
		t.Fatal(err)
	}
	allow := func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil }
	invoked := false
	check := func(_ context.Context, _ store.Tx, _ domain.Plan) error { invoked = true; return nil }
	makeService := func(validators map[string]kernel.ValidateEffect) kernel.Service {
		return kernel.NewServiceWithValidators(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), allow, validators)
	}
	good := makeService(map[string]kernel.ValidateEffect{id.Validator: check})
	p, err := good.Plan(ctx, kernel.PlanRequest{ActorID: principal.Participant, Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "example:one", "title": "Example"}}}})
	if err != nil {
		t.Fatal(err)
	}
	req := kernel.ApplyRequest{ActorID: principal.Participant, PlanID: p.ID, PlanHash: p.Hash}
	if _, err := makeService(map[string]kernel.ValidateEffect{"example.other.v2": check}).Apply(ctx, req); err == nil {
		t.Fatal("wrong validator version accepted")
	}
	op, err := good.Apply(ctx, req)
	if err != nil || !invoked {
		t.Fatalf("registered validator failed: %v", err)
	}
	if op.ValidatorID != id.Validator {
		t.Fatalf("receipt validator: %q", op.ValidatorID)
	}
	tx, err := st.OpenTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	history, err := tx.GetOperation(ctx, op.Seq)
	if err != nil || history.ValidatorID != id.Validator {
		t.Fatalf("history validator: %v, %v", history, err)
	}
	list, err := tx.GetOperationsForTarget(ctx, "example:one", 10, 0)
	if err != nil || len(list) != 1 || list[0].ValidatorID != id.Validator {
		t.Fatalf("target history validator: %v, %v", list, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	retry, err := good.Apply(ctx, req)
	if err != nil || retry.ValidatorID != id.Validator || retry.ID != op.ID {
		t.Fatalf("retry validator: %v, %v", retry, err)
	}
	if err := ledgeridentity.BindNew(ctx, st, id, now); err == nil {
		t.Fatal("rebind of nonempty Ledger accepted")
	}
	approvals := &approvalFixture{}
	authority := &authorityFixture{allow: true}
	gate := gardengate.PrincipalGate{Tenant: principal.Tenant, Gate: gardengate.Gate{Approvals: approvals, Authority: authority, Now: func() time.Time { return now }}}
	upgradeAuthorizer := gate.Authorize
	approve := func(p *domain.Plan) {
		approvals.approval = gardengate.Approval{ID: "approved", PlanID: p.ID, PlanHash: p.Hash, Approver: "person:approver", Executor: principal.Participant, AuthorityVersion: "v1", ExpiresAt: now.Add(time.Minute), Approved: true}
	}

	nextID := "example.other.v2"
	upgrade := kernel.NewServiceWithValidators(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), upgradeAuthorizer, map[string]kernel.ValidateEffect{id.Validator: check, nextID: check})
	transition, err := upgrade.Plan(ctx, kernel.PlanRequest{ActorID: principal.Participant, Intents: []domain.Intent{{Kind: domain.IntentActivateValidator, Payload: map[string]interface{}{"from": id.Validator, "to": nextID}}}})
	if err != nil {
		t.Fatal(err)
	}
	u := kernel.ApplyRequest{ActorID: principal.Participant, PlanID: transition.ID, PlanHash: transition.Hash}
	if _, err := upgrade.Apply(ctx, u); err == nil {
		t.Fatal("unapproved transition accepted")
	}
	u.ResolutionID = "approved"
	approve(transition)
	approvals.approval.PlanHash = "wrong"
	if _, err := upgrade.Apply(ctx, u); err == nil {
		t.Fatal("wrong plan approval accepted")
	}
	approve(transition)
	incompatible := kernel.NewServiceWithValidators(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), upgradeAuthorizer, map[string]kernel.ValidateEffect{id.Validator: check, nextID: func(context.Context, store.Tx, domain.Plan) error { return fmt.Errorf("incompatible graph") }})
	if _, err := incompatible.Apply(ctx, u); err == nil {
		t.Fatal("incompatible validator accepted")
	}
	missing := kernel.NewServiceWithValidators(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), upgradeAuthorizer, map[string]kernel.ValidateEffect{id.Validator: check})
	if _, err := missing.Apply(ctx, u); err == nil {
		t.Fatal("unavailable validator accepted")
	}
	transitionOp, err := upgrade.Apply(ctx, u)
	if err != nil || transitionOp.ValidatorID != id.Validator {
		t.Fatalf("transition failed: %v", err)
	}
	if err := ledgeridentity.RequireActiveValidator(ctx, st, id.Validator); err == nil {
		t.Fatal("old service startup accepted")
	}
	if err := ledgeridentity.RequireActiveValidator(ctx, st, id.Validator, nextID); err != nil {
		t.Fatalf("updated service startup: %v", err)
	}
	p2, err := upgrade.Plan(ctx, kernel.PlanRequest{ActorID: principal.Participant, Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "example:two", "title": "Example"}}}})
	if err != nil {
		t.Fatal(err)
	}
	approve(p2)
	u2 := kernel.ApplyRequest{ActorID: principal.Participant, PlanID: p2.ID, PlanHash: p2.Hash, ResolutionID: "approved"}
	if _, err := good.Apply(ctx, u2); err == nil {
		t.Fatal("obsolete validator accepted after transition")
	}
	op2, err := upgrade.Apply(ctx, u2)
	if err != nil || op2.ValidatorID != nextID {
		t.Fatalf("new validator failed: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO operations (seq, op_id, occurred_at, actor_id, capabilities, plan_id, plan_hash, class, changes_json) SELECT 999999, 'obsolete-writer', occurred_at, actor_id, capabilities, 'obsolete-plan', plan_hash, class, changes_json FROM operations WHERE seq=$1`, op2.Seq); err == nil {
		t.Fatal("obsolete writer without validator context accepted")
	}
	if err := st.RebuildGraphProjections(ctx); err != nil {
		t.Fatalf("rebuild after transition: %v", err)
	}
	reopened, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restarted := kernel.NewServiceWithValidators(reopened, planner.NewPlanner(reopened, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), upgradeAuthorizer, map[string]kernel.ValidateEffect{id.Validator: check, nextID: check})
	p3, err := restarted.Plan(ctx, kernel.PlanRequest{ActorID: principal.Participant, Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "example:three", "title": "Recovered"}}}})
	if err != nil {
		t.Fatal(err)
	}
	approve(p3)
	op3, err := restarted.Apply(ctx, kernel.ApplyRequest{ActorID: principal.Participant, PlanID: p3.ID, PlanHash: p3.Hash, ResolutionID: "approved"})
	if err != nil || op3.ValidatorID != nextID {
		t.Fatalf("restart validator: %v", err)
	}
	retire, err := restarted.Plan(ctx, kernel.PlanRequest{ActorID: principal.Participant, Intents: []domain.Intent{{Kind: domain.IntentRetireNode, Payload: map[string]interface{}{"node_id": "example:three"}}}})
	if err != nil {
		t.Fatal(err)
	}
	approve(retire)
	retired, err := restarted.Apply(ctx, kernel.ApplyRequest{ActorID: principal.Participant, PlanID: retire.ID, PlanHash: retire.Hash, ResolutionID: "approved"})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := reopened.AuditIdentities(ctx, []store.IdentityCandidate{{Kind: "node", ID: "example:three"}, {Kind: "node", ID: "example:unused"}})
	if err != nil || audit.Position != retired.Seq || len(audit.Entries) != 2 || !audit.Entries[0].SeenInHistory || audit.Entries[1].SeenInHistory {
		t.Fatalf("identity history audit: %+v %v", audit, err)
	}
	if _, err = reopened.AuditIdentities(ctx, []store.IdentityCandidate{{Kind: "node", ID: "example:three"}, {Kind: "node", ID: "example:three"}}); err == nil {
		t.Fatal("duplicate identity candidates accepted")
	}
	auditServer := httptest.NewServer(api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"other": {Service: restarted, Store: reopened, Tenant: principal.Tenant}}})
	defer auditServer.Close()
	auditRequest := func(token string) *http.Response {
		body := strings.NewReader(`{"candidates":[{"kind":"node","id":"example:three"},{"kind":"node","id":"example:unused"}]}`)
		r, e := http.NewRequest(http.MethodPost, auditServer.URL+"/v1/ledgers/other/identity-audit", body)
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		response, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		return response
	}
	deniedAudit := auditRequest(fixtureToken(t, principal, key))
	if deniedAudit.StatusCode != http.StatusForbidden {
		t.Fatalf("ordinary credential audited identities: %d", deniedAudit.StatusCode)
	}
	deniedAudit.Body.Close()
	auditor := principal
	auditor.Scopes = []string{"ledger.audit-identities:other"}
	permittedAudit := auditRequest(fixtureToken(t, auditor, key))
	var audited struct {
		Authority struct{ Tenant, Ledger string }
		Position  int64
		Entries   []store.IdentityAuditEntry
	}
	if permittedAudit.StatusCode != http.StatusOK || json.NewDecoder(permittedAudit.Body).Decode(&audited) != nil || audited.Authority.Tenant != principal.Tenant || audited.Authority.Ledger != "other" || audited.Position != retired.Seq || len(audited.Entries) != 2 || !audited.Entries[0].SeenInHistory || audited.Entries[1].SeenInHistory {
		t.Fatalf("authorized identity audit: %+v", audited)
	}
	permittedAudit.Body.Close()
	verifyValidatorRecovery(t, dsn, id.Validator, nextID)
}

// Restore the transitioned synthetic Ledger to the separately started test server.
func verifyValidatorRecovery(t *testing.T, sourceDSN, initial, active string) {
	t.Helper()
	container, restoreContainer, restoreURL := os.Getenv("GARDEN_TEST_POSTGRES_CONTAINER"), os.Getenv("GARDEN_TEST_RESTORE_CONTAINER"), os.Getenv("GARDEN_TEST_RESTORE_DATABASE_URL")
	if container == "" || restoreContainer == "" || restoreURL == "" || container == restoreContainer {
		if os.Getenv("GARDEN_REQUIRE_POSTGRES") == "1" {
			t.Fatal("independent synthetic recovery unavailable")
		}
		t.Log("independent synthetic recovery not configured")
		return
	}
	src, err := url.Parse(sourceDSN)
	if err != nil || src.Hostname() != "127.0.0.1" || src.Path != "/garden_test" || src.User == nil || src.User.Username() != "garden_test" {
		t.Fatal("invalid synthetic source")
	}
	schema := src.Query().Get("search_path")
	if !strings.HasPrefix(schema, "ga_test_") || len(schema) != len("ga_test_")+32 {
		t.Fatal("invalid synthetic schema")
	}
	dest, err := url.Parse(restoreURL)
	if err != nil || dest.Hostname() != "127.0.0.1" || dest.Host == src.Host || dest.Path != "/garden_test" || dest.User == nil || dest.User.Username() != "garden_test" {
		t.Fatal("invalid recovery server")
	}
	db, err := sql.Open("postgres", dest.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	name := "garden_validator_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err = db.Exec(`CREATE DATABASE ` + name); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := db.Exec(`DROP DATABASE ` + name); err != nil {
			t.Errorf("cleanup recovery: %v", err)
		}
	}()
	dump := exec.Command("docker", "exec", container, "pg_dump", "-U", "garden_test", "--no-owner", "--no-privileges", "--schema", schema, "garden_test")
	data, err := dump.Output()
	if err != nil {
		t.Fatal(err)
	}
	restore := exec.Command("docker", "exec", "-i", restoreContainer, "psql", "-U", "garden_test", "-v", "ON_ERROR_STOP=1", "-d", name)
	restore.Stdin = bytes.NewReader(data)
	if out, err := restore.CombinedOutput(); err != nil {
		t.Fatalf("restore: %v %s", err, out)
	}
	src.Host, src.Path = dest.Host, "/"+name
	restored, err := store.NewPostgresStore(src.String())
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if err = restored.VerifyProjections(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = ledgeridentity.RequireActiveValidator(context.Background(), restored, initial); err == nil {
		t.Fatal("recovered old validator accepted")
	}
	if err = ledgeridentity.RequireActiveValidator(context.Background(), restored, active); err != nil {
		t.Fatal(err)
	}
	check := func(context.Context, store.Tx, domain.Plan) error { return nil }
	svc := kernel.NewServiceWithValidators(restored, planner.NewPlanner(restored, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil }, map[string]kernel.ValidateEffect{active: check})
	plan, err := svc.Plan(context.Background(), kernel.PlanRequest{ActorID: "recovery:test", Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "example:recovered", "title": "Recovered"}}}})
	if err != nil {
		t.Fatal(err)
	}
	op, err := svc.Apply(context.Background(), kernel.ApplyRequest{ActorID: "recovery:test", PlanID: plan.ID, PlanHash: plan.Hash})
	if err != nil || op.ValidatorID != active {
		t.Fatalf("recovered operation validator: %v", err)
	}
}

// This test only runs when verify-postgres.sh created the source container.
// The new restore target is in that same disposable PostgreSQL instance.
func verifyIsolatedProductBackup(t *testing.T, source *sql.DB, dsn string, first, second int64) {
	t.Helper()
	container := os.Getenv("GARDEN_TEST_POSTGRES_CONTAINER")
	if container == "" {
		if os.Getenv("GARDEN_REQUIRE_POSTGRES") == "1" {
			t.Fatal("isolated backup/restore test not configured")
		}
		t.Log("isolated backup/restore test not configured")
		return
	}
	sourceURL, err := url.Parse(dsn)
	if err != nil || sourceURL.Hostname() != "127.0.0.1" || sourceURL.Path != "/garden_test" {
		t.Fatal("refusing non-synthetic backup source")
	}
	schema := sourceURL.Query().Get("search_path")
	if !strings.HasPrefix(schema, "ga_test_") || len(schema) != len("ga_test_")+32 {
		t.Fatal("refusing unexpected source schema")
	}
	restoreDB := "garden_restore_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err = source.Exec(`CREATE DATABASE ` + restoreDB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, e := source.Exec(`DROP DATABASE ` + restoreDB); e != nil {
			t.Errorf("remove disposable restore database: %v", e)
		}
	})
	dump := exec.Command("docker", "exec", container, "pg_dump", "-U", "garden_test", "--no-owner", "--no-privileges", "--schema", schema, "garden_test")
	var diagnostic bytes.Buffer
	dump.Stderr = &diagnostic
	content, err := dump.Output()
	if err != nil {
		t.Fatalf("backup failed: %v %s", err, diagnostic.String())
	}
	restore := exec.Command("docker", "exec", "-i", container, "psql", "-U", "garden_test", "-v", "ON_ERROR_STOP=1", "-d", restoreDB)
	restore.Stdin = bytes.NewReader(content)
	if output, e := restore.CombinedOutput(); e != nil {
		t.Fatalf("restore failed: %v %s", e, output)
	}
	sourceURL.Path = "/" + restoreDB
	restored, err := sql.Open("postgres", sourceURL.String())
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	for _, item := range []struct{ table, order string }{{"operations", "seq"}, {"nodes", "node_id"}, {"links", "link_id"}, {"materials", "material_id"}, {"garden_ledger_identity", "ledger_id"}} {
		query := `SELECT count(*), md5(COALESCE(string_agg(to_jsonb(t)::text, '|' ORDER BY ` + item.order + `), '')) FROM ` + item.table + ` t`
		var sc, rc int
		var sh, rh string
		if err := source.QueryRow(query).Scan(&sc, &sh); err != nil {
			t.Fatal(err)
		}
		if err := restored.QueryRow(query).Scan(&rc, &rh); err != nil {
			t.Fatal(err)
		}
		if sc != rc || sh != rh {
			t.Fatalf("restored %s differs from source", item.table)
		}
	}
	restoredStore, err := store.NewPostgresStore(sourceURL.String())
	if err != nil {
		t.Fatal(err)
	}
	defer restoredStore.Close()
	ctx := context.Background()
	if err = restoredStore.VerifyProjections(ctx); err != nil {
		t.Fatalf("restored projection integrity: %v", err)
	}
	tx, err := restoredStore.OpenTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	old, err := tx.GetNode(ctx, "work:w", first)
	if err != nil || old.Title != "Original" {
		t.Fatalf("restored old history: %+v %v", old, err)
	}
	current, err := tx.GetNode(ctx, "work:w", second)
	if err != nil || current.Title != "Amended" {
		t.Fatalf("restored amended history: %+v %v", current, err)
	}

}

// Restore the three synthetic authorities to a fresh database, then prove the
// restored participant can still execute within the restored standing grant.
func verifyIsolatedGovernedRecovery(t *testing.T, source *sql.DB, productDSN, peopleDSN, decisionDSN, token string, publicKey ed25519.PublicKey, grantID string, now time.Time) {
	t.Helper()
	container := os.Getenv("GARDEN_TEST_POSTGRES_CONTAINER")
	restoreContainer := os.Getenv("GARDEN_TEST_RESTORE_CONTAINER")
	restoreURL := os.Getenv("GARDEN_TEST_RESTORE_DATABASE_URL")
	if container == "" || restoreContainer == "" || restoreURL == "" || container == restoreContainer {
		if os.Getenv("GARDEN_REQUIRE_POSTGRES") == "1" {
			t.Fatal("isolated Garden restore unavailable")
		}
		t.Log("isolated Garden restore not configured")
		return
	}
	parse := func(raw string) *url.URL {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() != "127.0.0.1" || u.Path != "/garden_test" || u.User == nil || u.User.Username() != "garden_test" {
			t.Fatal("refusing non-synthetic restore source")
		}
		schema := u.Query().Get("search_path")
		if !strings.HasPrefix(schema, "ga_test_") || len(schema) != len("ga_test_")+32 {
			t.Fatal("refusing non-synthetic restore schema")
		}
		return u
	}
	pu, hu, du := parse(productDSN), parse(peopleDSN), parse(decisionDSN)
	targetURL, e := url.Parse(restoreURL)
	if e != nil || targetURL.Hostname() != "127.0.0.1" || targetURL.Host == pu.Host || targetURL.Path != "/garden_test" || targetURL.User == nil || targetURL.User.Username() != "garden_test" {
		t.Fatal("refusing non-independent recovery server")
	}
	target, e := sql.Open("postgres", targetURL.String())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { target.Close() })
	schemas := []string{pu.Query().Get("search_path"), hu.Query().Get("search_path"), du.Query().Get("search_path")}
	destDB := "garden_recovery_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, e := target.Exec(`CREATE DATABASE ` + destDB); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if _, e := target.Exec(`DROP DATABASE ` + destDB); e != nil {
			t.Errorf("remove synthetic recovery database: %v", e)
		}
	})
	args := []string{"exec", container, "pg_dump", "-U", "garden_test", "--no-owner", "--no-privileges"}
	for _, schema := range schemas {
		args = append(args, "--schema", schema)
	}
	args = append(args, "garden_test")
	dump := exec.Command("docker", args...)
	var diagnostics bytes.Buffer
	dump.Stderr = &diagnostics
	content, e := dump.Output()
	if e != nil {
		t.Fatalf("Garden backup failed: %v %s", e, diagnostics.String())
	}
	restore := exec.Command("docker", "exec", "-i", restoreContainer, "psql", "-U", "garden_test", "-v", "ON_ERROR_STOP=1", "-d", destDB)
	restore.Stdin = bytes.NewReader(content)
	if output, e := restore.CombinedOutput(); e != nil {
		t.Fatalf("Garden restore failed: %v %s", e, output)
	}
	pu.Path = "/" + destDB
	hu.Path = "/" + destDB
	du.Path = "/" + destDB
	pu.Host, hu.Host, du.Host = targetURL.Host, targetURL.Host, targetURL.Host
	restoredProduct, e := store.NewPostgresStore(pu.String())
	if e != nil {
		t.Fatal(e)
	}
	defer restoredProduct.Close()
	restoredPeople, e := store.NewPostgresStore(hu.String())
	if e != nil {
		t.Fatal(e)
	}
	defer restoredPeople.Close()
	restoredDecisions, e := store.NewPostgresStore(du.String())
	if e != nil {
		t.Fatal(e)
	}
	defer restoredDecisions.Close()
	restoredDB := restoredProduct.DB()
	for _, schema := range schemas {
		for _, item := range []struct{ table, order string }{{"operations", "seq"}, {"nodes", "node_id"}, {"links", "link_id"}, {"materials", "material_id"}} {
			query := `SELECT count(*), md5(COALESCE(string_agg(to_jsonb(t)::text, '|' ORDER BY ` + item.order + `), '')) FROM ` + schema + `.` + item.table + ` t`
			var sc, rc int
			var sh, rh string
			if e := source.QueryRow(query).Scan(&sc, &sh); e != nil {
				t.Fatal(e)
			}
			if e := restoredDB.QueryRow(query).Scan(&rc, &rh); e != nil {
				t.Fatal(e)
			}
			if sc != rc || sh != rh {
				t.Fatalf("restored authority %s.%s differs", schema, item.table)
			}
		}
	}
	checkCtx := context.Background()
	if e = restoredProduct.VerifyProjections(checkCtx); e != nil {
		t.Fatal(e)
	}
	if e = restoredPeople.VerifyProjections(checkCtx); e != nil {
		t.Fatal(e)
	}
	if e = restoredDecisions.VerifyProjections(checkCtx); e != nil {
		t.Fatal(e)
	}
	sources := gardengate.LedgerSources{People: restoredPeople, Decisions: restoredDecisions, TargetLedger: "product", Now: func() time.Time { return now }}
	credentialCheck := func(c context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(c, restoredPeople, p, "product", at)
	}
	verifier := auth.Verifier{PublicKey: publicKey, Issuer: "test-issuer", Audience: "garden", Now: func() time.Time { return now }, CheckCredential: credentialCheck}
	gate := gardengate.PrincipalGate{Tenant: "tenant.test", Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: func() time.Time { return now }}, Standing: productledger.StandingAuthorizer(restoredPeople, restoredProduct, func() time.Time { return now }), CheckCredential: credentialCheck}
	service := kernel.NewServiceWithValidators(restoredProduct, planner.NewPlanner(restoredProduct, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize, map[string]kernel.ValidateEffect{productledger.ValidatorID: productledger.ValidateEffect})
	server := httptest.NewServer(api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: service, Store: restoredProduct, Tenant: "tenant.test"}}})
	defer server.Close()
	post := func(path string, body interface{}) *http.Response {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequest(http.MethodPost, server.URL+path, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		response, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	var sourceBefore int64
	if e = source.QueryRow(`SELECT max(seq) FROM operations`).Scan(&sourceBefore); e != nil {
		t.Fatal(e)
	}
	meta := map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "work-item", "data": map[string]interface{}{"description": "A recovered scoped change", "snapshotMetadata": map[string]interface{}{"increment": "F1"}}}
	intents := []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "work:after-recovery", "title": "After recovery", "meta": meta}}, {Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:after-recovery", "from_node_id": "job:j", "to_node_id": "work:after-recovery", "type": "contains"}}}
	response := post("/v1/ledgers/product/plan", map[string]interface{}{"intents": intents})
	var plan domain.Plan
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&plan) != nil {
		response.Body.Close()
		t.Fatal("restored participant plan failed")
	}
	response.Body.Close()
	response = post("/v1/ledgers/product/apply", map[string]string{"plan_id": plan.ID, "plan_hash": plan.Hash, "approval_id": "standing:" + grantID})
	var operation domain.Operation
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&operation) != nil {
		response.Body.Close()
		t.Fatal("restored standing execution failed")
	}
	response.Body.Close()
	if operation.Authorization == nil || operation.Authorization.Reference != grantID || operation.Authorization.CredentialID != "credential:software-two" {
		t.Fatal("restored authorization or credential evidence missing")
	}
	var sourceAfter int64
	if e = source.QueryRow(`SELECT max(seq) FROM operations`).Scan(&sourceAfter); e != nil || sourceAfter != sourceBefore {
		t.Fatal("restore test altered source history")
	}
}

// Receipt lookup is an observation, not a terminal non-effect guarantee.
func TestOperationHistoryDistinguishesAbsenceAndOutage(t *testing.T) {
	_, dsn := database(t)
	st, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil })
	now := time.Now().UTC()
	key := []byte("0123456789abcdef0123456789abcdef")
	verifier := auth.Verifier{Key: key, Issuer: "test-issuer", Audience: "garden", Now: func() time.Time { return now }}
	principal := auth.Principal{Subject: "participant:test", Participant: "participant:test", Tenant: "tenant.test", Issuer: "test-issuer", Audience: "garden", Scopes: []string{"ledger.read:product"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	plan, err := svc.Plan(context.Background(), kernel.PlanRequest{ActorID: principal.Participant, Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "node:test", "title": "test"}}}})
	if err != nil {
		t.Fatal(err)
	}
	op, err := svc.Apply(context.Background(), kernel.ApplyRequest{ActorID: principal.Participant, PlanID: plan.ID, PlanHash: plan.Hash, ResolutionID: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: svc, Store: st, Tenant: "tenant.test"}}})
	defer server.Close()
	get := func(base, token, id string) (int, []byte) {
		t.Helper()
		req, e := http.NewRequest(http.MethodGet, base+"/v1/ledgers/product/operation?plan_id="+url.QueryEscape(id), nil)
		if e != nil {
			t.Fatal(e)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		body, e := io.ReadAll(resp.Body)
		if e != nil {
			t.Fatal(e)
		}
		return resp.StatusCode, body
	}
	token := fixtureToken(t, principal, key)
	if status, body := get(server.URL, token, plan.ID); status != http.StatusOK || !bytes.Contains(body, []byte(op.ID)) {
		t.Fatalf("committed history status %d body %s", status, body)
	}
	// A different authenticated participant can use the ordinary Product CLI
	// to inspect the exact receipt without access to the first Runtime journal.
	t.Run("independent participant CLI", func(t *testing.T) {
		if _, err := os.Stat("../../components/registry/dist/domains/product/cli.js"); err != nil {
			t.Skip("build the registry client to run this cross-language check")
		}
		other := principal
		other.Subject, other.Participant = "participant:reader", "participant:reader"
		inspect := func(reader auth.Principal, hash string) map[string]interface{} {
			t.Helper()
			command := exec.Command("node", "../../components/registry/dist/domains/product/cli.js", "inspect-receipt", plan.ID, hash)
			command.Env = append(os.Environ(), "GARDEN_PRODUCT_API="+server.URL, "GARDEN_TENANT=tenant.test", "GARDEN_PARTICIPANT_TOKEN="+fixtureToken(t, reader, key))
			out, e := command.CombinedOutput()
			if e != nil {
				t.Fatalf("independent inspection: %v: %s", e, out)
			}
			var result map[string]interface{}
			if e := json.Unmarshal(out, &result); e != nil {
				t.Fatalf("invalid inspection: %v: %s", e, out)
			}
			return result
		}
		if result := inspect(other, plan.Hash); result["state"] != "confirmed" || result["operationId"] != op.ID {
			t.Fatalf("reader receipt: %v", result)
		}
		if result := inspect(other, "sha256:incorrect"); result["state"] != "unknown" {
			t.Fatalf("hash mismatch: %v", result)
		}
		other.Scopes = []string{"ledger.plan"}
		if result := inspect(other, plan.Hash); result["state"] != "restricted" {
			t.Fatalf("restricted reader: %v", result)
		}
	})
	if status, body := get(server.URL, token, "plan:missing"); status != http.StatusNotFound || !bytes.Contains(body, []byte(`"terminal":false`)) {
		t.Fatalf("missing receipt status %d body %s", status, body)
	}
	if status, _ := get(server.URL, "", plan.ID); status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated history returned %d", status)
	}
	restricted := principal
	restricted.Scopes = []string{"ledger.plan"}
	if status, _ := get(server.URL, fixtureToken(t, restricted, key), plan.ID); status != http.StatusForbidden {
		t.Fatalf("restricted history returned %d", status)
	}
	unavailable, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	broken := httptest.NewServer(api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: svc, Store: unavailable, Tenant: "tenant.test"}}})
	defer broken.Close()
	if err = unavailable.Close(); err != nil {
		t.Fatal(err)
	}
	if status, body := get(broken.URL, token, plan.ID); status != http.StatusServiceUnavailable {
		t.Fatalf("unavailable history status %d body %s", status, body)
	}
}
