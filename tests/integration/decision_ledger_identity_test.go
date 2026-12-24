package integration

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/decisionledger"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/foundation"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/store"
)

func decisionLedgerTestStore(t *testing.T, dsn string) *store.PostgresStore {
	t.Helper()
	st, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func decisionLedgerTestContext(t *testing.T, base auth.Principal, now time.Time, scopes []string, required string) (auth.Principal, context.Context) {
	t.Helper()
	key := []byte("0123456789abcdef0123456789abcdef")
	principal := base
	principal.Scopes = append([]string(nil), scopes...)
	verifier := auth.Verifier{Key: key, Issuer: principal.Issuer, Audience: principal.Audience, Now: func() time.Time { return now }}
	ctx, err := verifier.Authenticate(context.Background(), fixtureToken(t, principal, key), required)
	if err != nil {
		t.Fatal(err)
	}
	return principal, ctx
}

func decisionLedgerTestAuthorize(actor string) kernel.AuthorizeApply {
	return func(_ context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
		if req.ActorID != actor || len(plan.Expanded) != 1 {
			return fmt.Errorf("test effect denied")
		}
		return nil
	}
}

func decisionLedgerTestApply(t *testing.T, ctx context.Context, svc kernel.Service, actor string, intents ...domain.Intent) (*domain.Plan, *domain.Operation) {
	t.Helper()
	plan, err := svc.Plan(ctx, kernel.PlanRequest{ActorID: actor, Intents: intents})
	if err != nil {
		t.Fatal(err)
	}
	op, err := svc.Apply(ctx, kernel.ApplyRequest{ActorID: actor, PlanID: plan.ID, PlanHash: plan.Hash})
	if err != nil {
		t.Fatal(err)
	}
	return plan, op
}

func decisionLedgerOperationFingerprint(t *testing.T, st *store.PostgresStore) string {
	t.Helper()
	rows, err := st.DB().QueryContext(context.Background(), `SELECT seq, op_id, actor_id, plan_id, plan_hash, changes_json::text FROM operations ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var result strings.Builder
	for rows.Next() {
		var seq int64
		var opID, actor, planID, planHash, changes string
		if err = rows.Scan(&seq, &opID, &actor, &planID, &planHash, &changes); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&result, "%d|%s|%s|%s|%s|%s\n", seq, opID, actor, planID, planHash, changes)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return result.String()
}

func decisionLedgerReadNode(t *testing.T, st *store.PostgresStore, id string, position int64) *domain.Node {
	t.Helper()
	tx, err := st.OpenTx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	node, err := tx.GetNode(context.Background(), id, position)
	if err != nil {
		t.Fatal(err)
	}
	return node
}

func TestDecisionLedgerFoundationProvisionsExactIdentityAndFailsClosed(t *testing.T) {
	_, peopleDSN := database(t)
	_, decisionDSN := database(t)
	people := decisionLedgerTestStore(t, peopleDSN)
	decision := decisionLedgerTestStore(t, decisionDSN)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	tenant := "tenant.decision-foundation"
	principal, verified := seedIdentityOwner(t, people, tenant, decisionledger.LedgerID, now)
	expected := ledgeridentity.Identity{Tenant: tenant, Ledger: decisionledger.LedgerID, Validator: decisionledger.ValidatorID}
	ctx := context.Background()

	if err := ledgeridentity.Require(ctx, decision, expected); err == nil {
		t.Fatal("Decision identity existed before provisioning")
	}
	if err := ledgeridentity.RequireActiveValidator(ctx, decision, decisionledger.ValidatorID); err == nil {
		t.Fatal("missing Decision identity reported an active validator")
	}
	if err := ledgeridentity.RequireActiveBinding(ctx, decision, tenant, decisionledger.LedgerID); err == nil {
		t.Fatal("missing Decision identity reported an active binding")
	}
	if err := foundation.EstablishDecision(verified, people, decision, tenant, principal.Participant, "grant:missing", clock); err == nil {
		t.Fatal("Decision foundation accepted without manager authority")
	}
	var identityCount int
	if err := decision.DB().QueryRowContext(ctx, `SELECT count(*) FROM garden_ledger_identity`).Scan(&identityCount); err != nil || identityCount != 0 {
		t.Fatalf("denied foundation changed identity rows: %d %v", identityCount, err)
	}

	manager := seedManagerGrant(t, people, verified, principal.Participant, tenant, decisionledger.LedgerID, now)
	if err := foundation.EstablishDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err != nil {
		t.Fatal(err)
	}
	if err := ledgeridentity.Require(ctx, decision, expected); err != nil {
		t.Fatal(err)
	}
	if err := ledgeridentity.RequireActiveValidator(ctx, decision, decisionledger.ValidatorID); err != nil {
		t.Fatal(err)
	}
	if err := ledgeridentity.RequireActiveBinding(ctx, decision, tenant, decisionledger.LedgerID); err != nil {
		t.Fatal(err)
	}
	if position, err := decision.ResolveAsOf(ctx, domain.AsOf{}); err != nil || position != 0 {
		t.Fatalf("identity provisioning changed Decision history: %d %v", position, err)
	}
	for _, wrong := range []ledgeridentity.Identity{
		{Tenant: "tenant.other", Ledger: decisionledger.LedgerID, Validator: decisionledger.ValidatorID},
		{Tenant: tenant, Ledger: "product", Validator: decisionledger.ValidatorID},
		{Tenant: tenant, Ledger: decisionledger.LedgerID, Validator: "garden.decision.graph.incompatible"},
	} {
		if err := ledgeridentity.Require(ctx, decision, wrong); err == nil {
			t.Fatalf("incorrect Decision identity accepted: %+v", wrong)
		}
	}
	if err := ledgeridentity.RequireActiveBinding(ctx, decision, "tenant.other", decisionledger.LedgerID); err == nil {
		t.Fatal("wrong tenant active binding accepted")
	}
	if err := ledgeridentity.RequireActiveBinding(ctx, decision, tenant, "product"); err == nil {
		t.Fatal("wrong Ledger active binding accepted")
	}
	if err := foundation.EstablishDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err != nil {
		t.Fatalf("repeated provisioning was not idempotent: %v", err)
	}

	imposter := principal
	imposter.Participant = "person:imposter"
	imposter.Subject = "imposter"
	_, imposterCtx := decisionLedgerTestContext(t, imposter, now, []string{"garden.genesis"}, "garden.genesis")
	if err := foundation.EstablishDecision(imposterCtx, people, decision, tenant, principal.Participant, manager, clock); err == nil {
		t.Fatal("participant impersonation accepted")
	}
	_, peopleOnlyCtx := decisionLedgerTestContext(t, principal, now, []string{"people.grant"}, "people.grant")
	if err := foundation.EstablishDecision(peopleOnlyCtx, people, decision, tenant, principal.Participant, manager, clock); err == nil {
		t.Fatal("foundation accepted without genesis scope")
	}
	otherTenant := principal
	otherTenant.Tenant = "tenant.other"
	otherTenant.Subject = "other-owner"
	_, otherTenantCtx := decisionLedgerTestContext(t, otherTenant, now, []string{"garden.genesis"}, "garden.genesis")
	if err := foundation.EstablishDecision(otherTenantCtx, people, decision, tenant, principal.Participant, manager, clock); err == nil {
		t.Fatal("cross-tenant founding accepted")
	}
	later := now.Add(2 * time.Hour)
	if err := foundation.EstablishDecision(verified, people, decision, tenant, principal.Participant, manager, func() time.Time { return later }); err == nil {
		t.Fatal("expired founding principal accepted")
	}
	if err := ledgeridentity.Require(ctx, decision, expected); err != nil {
		t.Fatalf("failed founding attempts changed identity: %v", err)
	}

	if _, err := governance.RevokeGrant(verified, people, tenant, manager, clock); err != nil {
		t.Fatal(err)
	}
	if err := foundation.EstablishDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err == nil {
		t.Fatal("revoked manager authority accepted")
	}
}

func TestDecisionLedgerFoundationRejectsConflictingIdentityAndIncompatibleValidator(t *testing.T) {
	for _, tc := range []struct {
		name     string
		identity ledgeridentity.Identity
	}{
		{"wrong tenant", ledgeridentity.Identity{Tenant: "tenant.other", Ledger: decisionledger.LedgerID, Validator: decisionledger.ValidatorID}},
		{"wrong ledger", ledgeridentity.Identity{Tenant: "tenant.decision-conflict", Ledger: "product", Validator: decisionledger.ValidatorID}},
		{"incompatible validator", ledgeridentity.Identity{Tenant: "tenant.decision-conflict", Ledger: decisionledger.LedgerID, Validator: "garden.decision.graph.incompatible"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, peopleDSN := database(t)
			_, decisionDSN := database(t)
			people := decisionLedgerTestStore(t, peopleDSN)
			decision := decisionLedgerTestStore(t, decisionDSN)
			now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
			clock := func() time.Time { return now }
			tenant := "tenant.decision-conflict"
			principal, verified := seedIdentityOwner(t, people, tenant, decisionledger.LedgerID, now)
			manager := seedManagerGrant(t, people, verified, principal.Participant, tenant, decisionledger.LedgerID, now)
			ctx := context.Background()

			if tc.identity.Tenant == tenant {
				if err := ledgeridentity.BindNew(verified, decision, tc.identity, now); err != nil {
					t.Fatal(err)
				}
			} else if _, err := decision.DB().ExecContext(ctx, `INSERT INTO garden_ledger_identity(tenant_id,ledger_id,validator_id) VALUES($1,$2,$3)`, tc.identity.Tenant, tc.identity.Ledger, tc.identity.Validator); err != nil {
				t.Fatal(err)
			}
			if err := foundation.EstablishDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err == nil {
				t.Fatal("conflicting Decision identity adopted")
			}
			if err := ledgeridentity.Require(ctx, decision, tc.identity); err != nil {
				t.Fatalf("conflicting provisioning altered identity: %v", err)
			}
			if tc.name != "incompatible validator" {
				if err := ledgeridentity.RequireActiveBinding(ctx, decision, tenant, decisionledger.LedgerID); err == nil {
					t.Fatal("conflicting identity reported an active Decision binding")
				}
				return
			}
			if err := ledgeridentity.RequireActiveValidator(ctx, decision, decisionledger.ValidatorID); err == nil {
				t.Fatal("incompatible validator reported active")
			}
			approvalGrant := governance.Grant{ID: "grant:decision-approve", Subject: principal.Participant, Permission: "approve", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
			if _, err := governance.CreateGrant(verified, people, tenant, approvalGrant, clock); err != nil {
				t.Fatal(err)
			}
			if _, err := governance.Approve(verified, people, decision, tenant, approvalGrant.ID, "product", "decision:approval", "plan:one", "sha256:"+strings.Repeat("a", 64), "person:executor", "grant:execute", now.Add(5*time.Minute), clock); err == nil {
				t.Fatal("Decision write accepted with incompatible validator")
			}
			if position, err := decision.ResolveAsOf(ctx, domain.AsOf{}); err != nil || position != 0 {
				t.Fatalf("failed validator write changed history: %d %v", position, err)
			}
		})
	}
}

func TestDecisionLedgerFoundationDoesNotAdoptHistoricalDecisions(t *testing.T) {
	_, peopleDSN := database(t)
	_, decisionDSN := database(t)
	people := decisionLedgerTestStore(t, peopleDSN)
	decision := decisionLedgerTestStore(t, decisionDSN)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	tenant := "tenant.decision-history"
	principal, verified := seedIdentityOwner(t, people, tenant, decisionledger.LedgerID, now)
	manager := seedManagerGrant(t, people, verified, principal.Participant, tenant, decisionledger.LedgerID, now)
	approvalGrant := governance.Grant{ID: "grant:decision-approve", Subject: principal.Participant, Permission: "approve", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, err := governance.CreateGrant(verified, people, tenant, approvalGrant, clock); err != nil {
		t.Fatal(err)
	}
	if _, err := governance.Approve(verified, people, decision, tenant, approvalGrant.ID, "product", "decision:existing", "plan:existing", "sha256:"+strings.Repeat("b", 64), "person:executor", "grant:execute", now.Add(5*time.Minute), clock); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	beforePosition, err := decision.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil || beforePosition == 0 {
		t.Fatalf("historical Decision not written: %d %v", beforePosition, err)
	}
	beforeNode := decisionLedgerReadNode(t, decision, "decision:existing", beforePosition)
	beforeOperations := decisionLedgerOperationFingerprint(t, decision)

	if err := foundation.EstablishDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err == nil {
		t.Fatal("non-empty Decision Ledger was adopted")
	}
	var identityCount int
	if err := decision.DB().QueryRowContext(ctx, `SELECT count(*) FROM garden_ledger_identity`).Scan(&identityCount); err != nil || identityCount != 0 {
		t.Fatalf("failed adoption changed identity rows: %d %v", identityCount, err)
	}
	afterPosition, err := decision.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil || afterPosition != beforePosition {
		t.Fatalf("failed adoption changed Decision position: %d %v", afterPosition, err)
	}
	if afterOperations := decisionLedgerOperationFingerprint(t, decision); afterOperations != beforeOperations {
		t.Fatal("failed adoption altered Decision operations")
	}
	afterNode := decisionLedgerReadNode(t, decision, "decision:existing", beforePosition)
	if !reflect.DeepEqual(beforeNode, afterNode) {
		t.Fatalf("failed adoption altered historical Decision: %+v != %+v", afterNode, beforeNode)
	}
	if err := ledgeridentity.Require(ctx, decision, ledgeridentity.Identity{Tenant: tenant, Ledger: decisionledger.LedgerID, Validator: decisionledger.ValidatorID}); err == nil {
		t.Fatal("failed adoption established identity")
	}
	if _, err := governance.Approve(verified, people, decision, tenant, approvalGrant.ID, "product", "decision:later", "plan:later", "sha256:"+strings.Repeat("c", 64), "person:executor", "grant:execute", now.Add(5*time.Minute), clock); err != nil {
		t.Fatalf("existing unbound Decision Ledger became unusable: %v", err)
	}
	if err := decision.DB().QueryRowContext(ctx, `SELECT count(*) FROM garden_ledger_identity`).Scan(&identityCount); err != nil || identityCount != 0 {
		t.Fatalf("legacy write established implicit identity: %d %v", identityCount, err)
	}
	if !reflect.DeepEqual(beforeNode, decisionLedgerReadNode(t, decision, "decision:existing", beforePosition)) {
		t.Fatal("legacy write altered earlier Decision at its recorded position")
	}
}

func TestBoundDecisionLedgerAcceptsExistingDecisionWritersAndRelationships(t *testing.T) {
	_, peopleDSN := database(t)
	_, decisionDSN := database(t)
	_, contentDSN := database(t)
	_, targetDSN := database(t)
	people := decisionLedgerTestStore(t, peopleDSN)
	decision := decisionLedgerTestStore(t, decisionDSN)
	content := decisionLedgerTestStore(t, contentDSN)
	target := decisionLedgerTestStore(t, targetDSN)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	tenant := "tenant.decision-bound"
	principal, verified := seedIdentityOwner(t, people, tenant, decisionledger.LedgerID, now)
	manager := seedManagerGrant(t, people, verified, principal.Participant, tenant, decisionledger.LedgerID, now)
	if err := foundation.EstablishDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err != nil {
		t.Fatal(err)
	}
	approvalGrant := governance.Grant{ID: "grant:decision-approve", Subject: principal.Participant, Permission: "approve", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, err := governance.CreateGrant(verified, people, tenant, approvalGrant, clock); err != nil {
		t.Fatal(err)
	}
	if _, err := governance.Approve(verified, people, decision, tenant, approvalGrant.ID, "product", "decision:approval", "plan:one", "sha256:"+strings.Repeat("d", 64), "person:executor", "grant:execute", now.Add(5*time.Minute), clock); err != nil {
		t.Fatalf("plan approval rejected on bound Decision Ledger: %v", err)
	}

	targetService := kernel.NewService(target, planner.NewPlanner(target, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), decisionLedgerTestAuthorize(principal.Participant))
	targetPlan, targetOp := decisionLedgerTestApply(t, context.Background(), targetService, principal.Participant, domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "product:effect", "title": "Authoritative effect", "meta": map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "product", "data": map[string]interface{}{"description": "Synthetic", "purpose": "Test observation"}}}})
	observeProductGrant := governance.Grant{ID: "grant:observe-product", Subject: principal.Participant, Permission: "observe", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, err := governance.CreateGrant(verified, people, tenant, observeProductGrant, clock); err != nil {
		t.Fatal(err)
	}
	_, observeCtx := decisionLedgerTestContext(t, principal, now, []string{"decision.observe"}, "decision.observe")
	if _, err := governance.Observe(observeCtx, people, decision, target, tenant, observeProductGrant.ID, "product", "decision:observed", targetPlan.ID, targetPlan.Hash, targetOp.ID, clock); err != nil {
		t.Fatalf("observed outcome rejected on bound Decision Ledger: %v", err)
	}

	contentService := kernel.NewService(content, planner.NewPlanner(content, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), decisionLedgerTestAuthorize(principal.Participant))
	decisionLedgerTestApply(t, context.Background(), contentService, principal.Participant, domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "content:evidence:one", "title": "Evidence", "meta": map[string]interface{}{"version": "v1"}}})
	observeContentGrant := governance.Grant{ID: "grant:observe-content", Subject: principal.Participant, Permission: "observe", TargetLedger: "content", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, err := governance.CreateGrant(verified, people, tenant, observeContentGrant, clock); err != nil {
		t.Fatal(err)
	}
	_, evidenceCtx := decisionLedgerTestContext(t, principal, now, []string{"decision.observe", "ledger.read:content"}, "decision.observe")
	if _, err := governance.RecordEvidenceReference(evidenceCtx, people, decision, content, tenant, observeContentGrant.ID, "decision:evidence-ref", "decision:approval", "content:evidence:one", clock); err != nil {
		t.Fatalf("evidence reference rejected on bound Decision Ledger: %v", err)
	}

	decisionService := kernel.NewServiceWithValidators(decision, planner.NewPlanner(decision, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), decisionLedgerTestAuthorize(principal.Participant), map[string]kernel.ValidateEffect{decisionledger.ValidatorID: decisionledger.Validator(tenant)})
	create := func(id, title, kind string, data map[string]interface{}) {
		t.Helper()
		intent := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": map[string]interface{}{"ledger_id": decisionledger.LedgerID, "schema_version": "1.0.0", "resource_type": kind, "data": data}}}
		decisionLedgerTestApply(t, context.Background(), decisionService, principal.Participant, intent)
	}
	hash := strings.Repeat("e", 64)
	create("decision:proposal", "Proposal", "proposal", map[string]interface{}{"title": "Proposal", "summary": "A bounded proposal", "desiredChange": "Change one outcome", "options": []string{"decision:option"}, "provenance": map[string]interface{}{}})
	create("decision:plan", "Plan", "plan", map[string]interface{}{"title": "Plan", "summary": "A bounded plan", "proposalAddress": "decision:proposal", "planHash": hash, "expiresAt": now.Add(time.Hour).UTC().Format(time.RFC3339Nano), "operations": []map[string]interface{}{{"kind": "CreateNode"}}, "provenance": map[string]interface{}{}})
	create("decision:resolution", "Resolution", "resolution", map[string]interface{}{"title": "Resolution", "summary": "Approved plan", "planAddress": "decision:plan", "planHash": hash, "outcome": "approved", "conditions": []string{"bounded scope"}, "authorityReport": "authority", "policyReport": "policy", "provenance": map[string]interface{}{}})
	for _, link := range []domain.Intent{
		{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:decides", "from_node_id": "decision:proposal", "to_node_id": "decision:plan", "type": "decides"}},
		{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:implements", "from_node_id": "decision:resolution", "to_node_id": "decision:plan", "type": "implements"}},
	} {
		decisionLedgerTestApply(t, context.Background(), decisionService, principal.Participant, link)
	}
	if err := ledgeridentity.Require(context.Background(), decision, ledgeridentity.Identity{Tenant: tenant, Ledger: decisionledger.LedgerID, Validator: decisionledger.ValidatorID}); err != nil {
		t.Fatalf("existing Decision writers altered identity: %v", err)
	}
}
