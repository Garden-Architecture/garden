package integration

import (
	"context"
	"reflect"
	"strings"
	"sync"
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

func unboundDecisionService(st *store.PostgresStore, actor string) kernel.Service {
	return kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), decisionLedgerTestAuthorize(actor))
}

func boundDecisionService(st *store.PostgresStore, actor, tenant string) kernel.Service {
	return kernel.NewServiceWithValidators(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), decisionLedgerTestAuthorize(actor), map[string]kernel.ValidateEffect{decisionledger.ValidatorID: decisionledger.Validator(tenant)})
}

func decisionStructuredIntent(id, title, kind string, data map[string]interface{}) domain.Intent {
	return domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": map[string]interface{}{"ledger_id": decisionledger.LedgerID, "schema_version": "1.0.0", "resource_type": kind, "data": data}}}
}

func decisionGovernanceIntent(id, title string, meta map[string]interface{}) domain.Intent {
	return domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": meta}}
}

func seedDecisionAdoptionAuthority(t *testing.T, people *store.PostgresStore, tenant string, now time.Time) (auth.Principal, context.Context, string) {
	t.Helper()
	principal, verified := seedIdentityOwner(t, people, tenant, decisionledger.LedgerID, now)
	manager := seedManagerGrant(t, people, verified, principal.Participant, tenant, decisionledger.LedgerID, now)
	return principal, verified, manager
}

func seedDecisionApprovalGrant(t *testing.T, verified context.Context, people *store.PostgresStore, tenant, subject string, now time.Time) governance.Grant {
	t.Helper()
	grant := governance.Grant{ID: "grant:adoption-approve", Subject: subject, Permission: "approve", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, err := governance.CreateGrant(verified, people, tenant, grant, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	return grant
}

func TestDecisionLedgerAdoptionPreservesHistoricalRecordsAndBindsValidator(t *testing.T) {
	_, peopleDSN := database(t)
	_, decisionDSN := database(t)
	people := decisionLedgerTestStore(t, peopleDSN)
	decision := decisionLedgerTestStore(t, decisionDSN)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	tenant := "tenant.decision-adopt"
	principal, verified, manager := seedDecisionAdoptionAuthority(t, people, tenant, now)
	ctx := context.Background()
	approvalGrant := seedDecisionApprovalGrant(t, verified, people, tenant, principal.Participant, now)
	author := governance.Participant{ID: "person:adoption-author", Title: "Adoption author"}
	if _, err := governance.ManageParticipant(verified, people, tenant, manager, decisionledger.LedgerID, "create", author, clock); err != nil {
		t.Fatal(err)
	}

	hash := strings.Repeat("e", 64)
	if _, err := governance.Approve(verified, people, decision, tenant, approvalGrant.ID, "product", "decision:approval", "plan:one", "sha256:"+hash, "person:executor", "grant:execute", now.Add(5*time.Minute), clock); err != nil {
		t.Fatal(err)
	}
	unbound := unboundDecisionService(decision, principal.Participant)
	authorService := unboundDecisionService(decision, author.ID)
	decisionLedgerTestApply(t, ctx, authorService, author.ID, decisionStructuredIntent("decision:proposal", "Proposal", "proposal", map[string]interface{}{"summary": "A proposal", "desiredChange": "Change"}))
	for _, intent := range []domain.Intent{
		decisionStructuredIntent("decision:resolution", "Resolution", "resolution", map[string]interface{}{"summary": "Resolved", "planHash": hash, "outcome": "approved", "provenance": map[string]interface{}{"source": "legacy"}}),
		decisionStructuredIntent("decision:retired", "Retired option", "option", map[string]interface{}{"summary": "Retired"}),
		{Kind: domain.IntentRetireNode, Payload: map[string]interface{}{"node_id": "decision:retired"}},
		{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:decides", "from_node_id": "decision:proposal", "to_node_id": "decision:resolution", "type": "decides"}},
		{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:implements", "from_node_id": "decision:resolution", "to_node_id": "decision:proposal", "type": "implements"}},
		decisionGovernanceIntent("decision:legacy-approval", "Approved plan", map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_id": "plan:legacy", "plan_hash": hash, "approver": principal.Participant, "executor": "person:executor"}),
	} {
		decisionLedgerTestApply(t, ctx, unbound, principal.Participant, intent)
	}
	beforePosition, err := decision.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil || beforePosition == 0 {
		t.Fatalf("historical Decision Ledger unavailable: %d %v", beforePosition, err)
	}
	beforeOperations := decisionLedgerOperationFingerprint(t, decision)
	beforeApproval := decisionLedgerReadNode(t, decision, "decision:approval", beforePosition)
	beforeProposal := decisionLedgerReadNode(t, decision, "decision:proposal", beforePosition)

	if err := foundation.AdoptDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err != nil {
		t.Fatalf("Decision adoption failed: %v", err)
	}
	expected := ledgeridentity.Identity{Tenant: tenant, Ledger: decisionledger.LedgerID, Validator: decisionledger.ValidatorID}
	if err := ledgeridentity.Require(ctx, decision, expected); err != nil {
		t.Fatal(err)
	}
	if err := ledgeridentity.RequireActiveValidator(ctx, decision, decisionledger.ValidatorID); err != nil {
		t.Fatal(err)
	}
	if err := ledgeridentity.RequireActiveBinding(ctx, decision, tenant, decisionledger.LedgerID); err != nil {
		t.Fatal(err)
	}
	afterPosition, err := decision.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil || afterPosition != beforePosition {
		t.Fatalf("adoption changed Decision position: %d -> %d (%v)", beforePosition, afterPosition, err)
	}
	if after := decisionLedgerOperationFingerprint(t, decision); after != beforeOperations {
		t.Fatal("adoption rewrote or appended historical Decision operations")
	}
	if !reflect.DeepEqual(beforeApproval, decisionLedgerReadNode(t, decision, "decision:approval", beforePosition)) {
		t.Fatal("adoption altered historical Decision approval")
	}
	if !reflect.DeepEqual(beforeProposal, decisionLedgerReadNode(t, decision, "decision:proposal", beforePosition)) {
		t.Fatal("adoption altered historical Decision proposal")
	}
	var labeled int
	if err := decision.DB().QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE validator_id IS NOT NULL`).Scan(&labeled); err != nil || labeled != 0 {
		t.Fatalf("adoption labelled historical operations: %d %v", labeled, err)
	}
	if err := foundation.AdoptDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err != nil {
		t.Fatalf("repeated adoption failed: %v", err)
	}

	bound := boundDecisionService(decision, principal.Participant, tenant)
	_, created := decisionLedgerTestApply(t, ctx, bound, principal.Participant, decisionStructuredIntent("decision:option", "Option", "option", map[string]interface{}{"summary": "Bounded option"}))
	if created.ValidatorID != decisionledger.ValidatorID {
		t.Fatalf("new Decision operation not validator-labelled: %+v", created)
	}
	foreign := decisionStructuredIntent("decision:foreign", "Foreign", "proposal", map[string]interface{}{"summary": "Foreign"})
	foreign.Payload["meta"] = map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "product", "data": map[string]interface{}{"description": "foreign"}}
	rejected, err := bound.Plan(ctx, kernel.PlanRequest{ActorID: principal.Participant, Intents: []domain.Intent{foreign}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bound.Apply(ctx, kernel.ApplyRequest{ActorID: principal.Participant, PlanID: rejected.ID, PlanHash: rejected.Hash}); err == nil {
		t.Fatal("adopted Decision Ledger accepted a foreign node")
	}
	approveOp, err := governance.Approve(verified, people, decision, tenant, approvalGrant.ID, "product", "decision:approved-later", "plan:later", "sha256:"+strings.Repeat("f", 64), "person:executor", "grant:execute", now.Add(5*time.Minute), clock)
	if err != nil {
		t.Fatalf("bound Decision approval failed: %v", err)
	}
	if approveOp.ValidatorID != decisionledger.ValidatorID {
		t.Fatalf("bound Decision approval not validator-labelled: %+v", approveOp)
	}
	if err := decision.DB().QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE seq <= $1 AND validator_id IS NOT NULL`, beforePosition).Scan(&labeled); err != nil || labeled != 0 {
		t.Fatalf("post-adoption writes altered historical validator context: %d %v", labeled, err)
	}
	if decisionLedgerOperationFingerprint(t, decision) == beforeOperations {
		t.Fatal("post-adoption writes were not recorded")
	}
}

func TestDecisionLedgerAdoptionFailsClosedOnProvenanceAuthorityAndCompatibility(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	hash := strings.Repeat("b", 64)
	ctx := context.Background()

	t.Run("empty ledger requires founding", func(t *testing.T) {
		_, peopleDSN := database(t)
		_, decisionDSN := database(t)
		people := decisionLedgerTestStore(t, peopleDSN)
		decision := decisionLedgerTestStore(t, decisionDSN)
		tenant := "tenant.decision-empty"
		principal, verified, manager := seedDecisionAdoptionAuthority(t, people, tenant, now)
		if err := foundation.AdoptDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err == nil {
			t.Fatal("empty Decision Ledger adopted instead of founded")
		}
		var identities int
		if err := decision.DB().QueryRowContext(ctx, `SELECT count(*) FROM garden_ledger_identity`).Scan(&identities); err != nil || identities != 0 {
			t.Fatalf("failed empty adoption established identity: %d %v", identities, err)
		}
		if err := foundation.EstablishDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err != nil {
			t.Fatalf("founding empty Decision Ledger failed: %v", err)
		}
	})

	t.Run("conflicting identity", func(t *testing.T) {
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
				tenant := "tenant.decision-conflict"
				principal, verified, manager := seedDecisionAdoptionAuthority(t, people, tenant, now)
				if tc.identity.Tenant == tenant {
					if err := ledgeridentity.BindNew(verified, decision, tc.identity, now); err != nil {
						t.Fatal(err)
					}
				} else if _, err := decision.DB().ExecContext(ctx, `INSERT INTO garden_ledger_identity(tenant_id,ledger_id,validator_id) VALUES($1,$2,$3)`, tc.identity.Tenant, tc.identity.Ledger, tc.identity.Validator); err != nil {
					t.Fatal(err)
				}
				if err := foundation.AdoptDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err == nil {
					t.Fatal("conflicting Decision identity adopted")
				}
				if err := ledgeridentity.Require(ctx, decision, tc.identity); err != nil {
					t.Fatalf("failed adoption altered existing identity: %v", err)
				}
			})
		}
	})

	t.Run("retired foreign record is not hidden by active graph validation", func(t *testing.T) {
		_, peopleDSN := database(t)
		_, decisionDSN := database(t)
		people := decisionLedgerTestStore(t, peopleDSN)
		decision := decisionLedgerTestStore(t, decisionDSN)
		tenant := "tenant.decision-history"
		principal, verified, manager := seedDecisionAdoptionAuthority(t, people, tenant, now)
		unbound := unboundDecisionService(decision, principal.Participant)
		decisionLedgerTestApply(t, ctx, unbound, principal.Participant, decisionStructuredIntent("decision:proposal", "Proposal", "proposal", map[string]interface{}{"summary": "A proposal"}))
		foreign := decisionStructuredIntent("product:retired", "Product", "product", map[string]interface{}{"description": "foreign"})
		foreign.Payload["meta"] = map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "product", "data": map[string]interface{}{"description": "foreign"}}
		decisionLedgerTestApply(t, ctx, unbound, principal.Participant, foreign)
		decisionLedgerTestApply(t, ctx, unbound, principal.Participant, domain.Intent{Kind: domain.IntentRetireNode, Payload: map[string]interface{}{"node_id": "product:retired"}})
		before := decisionLedgerOperationFingerprint(t, decision)
		if err := foundation.AdoptDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err == nil {
			t.Fatal("Decision Ledger with retired foreign history adopted")
		}
		var identities int
		if err := decision.DB().QueryRowContext(ctx, `SELECT count(*) FROM garden_ledger_identity`).Scan(&identities); err != nil || identities != 0 {
			t.Fatalf("failed adoption established identity: %d %v", identities, err)
		}
		if decisionLedgerOperationFingerprint(t, decision) != before {
			t.Fatal("failed adoption altered historical operations")
		}
	})

	t.Run("actor missing from People provenance", func(t *testing.T) {
		_, peopleDSN := database(t)
		_, decisionDSN := database(t)
		people := decisionLedgerTestStore(t, peopleDSN)
		decision := decisionLedgerTestStore(t, decisionDSN)
		tenant := "tenant.decision-actor"
		principal, verified, manager := seedDecisionAdoptionAuthority(t, people, tenant, now)
		unbound := unboundDecisionService(decision, "person:stranger")
		decisionLedgerTestApply(t, ctx, unbound, "person:stranger", decisionStructuredIntent("decision:proposal", "Proposal", "proposal", map[string]interface{}{"summary": "Unverified"}))
		if err := foundation.AdoptDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err == nil {
			t.Fatal("Decision Ledger with unattributable actor adopted")
		}
	})

	t.Run("approval grant provenance mismatch", func(t *testing.T) {
		_, peopleDSN := database(t)
		_, decisionDSN := database(t)
		people := decisionLedgerTestStore(t, peopleDSN)
		decision := decisionLedgerTestStore(t, decisionDSN)
		tenant := "tenant.decision-grant"
		principal, verified, manager := seedDecisionAdoptionAuthority(t, people, tenant, now)
		other := governance.Grant{ID: "grant:unrelated", Subject: principal.Participant, Permission: "observe", TargetLedger: "content", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
		if _, err := governance.CreateGrant(verified, people, tenant, other, clock); err != nil {
			t.Fatal(err)
		}
		unbound := unboundDecisionService(decision, principal.Participant)
		decisionLedgerTestApply(t, ctx, unbound, principal.Participant, decisionGovernanceIntent("decision:approval", "Approved plan", map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_id": "plan:one", "plan_hash": hash, "approver": principal.Participant, "executor": "person:executor", "target_ledger": "product", "approval_grant": other.ID}))
		if err := foundation.AdoptDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err == nil {
			t.Fatal("Decision Ledger with mismatched grant provenance adopted")
		}
	})

	t.Run("validator incompatibility", func(t *testing.T) {
		_, peopleDSN := database(t)
		_, decisionDSN := database(t)
		people := decisionLedgerTestStore(t, peopleDSN)
		decision := decisionLedgerTestStore(t, decisionDSN)
		tenant := "tenant.decision-compat"
		principal, verified, manager := seedDecisionAdoptionAuthority(t, people, tenant, now)
		unbound := unboundDecisionService(decision, principal.Participant)
		decisionLedgerTestApply(t, ctx, unbound, principal.Participant, decisionStructuredIntent("decision:incompatible", "Resolution", "resolution", map[string]interface{}{"outcome": 7}))
		if err := foundation.AdoptDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err == nil {
			t.Fatal("Decision Ledger incompatible with Decision validator adopted")
		}
	})

	t.Run("pending validator binding conflicts", func(t *testing.T) {
		_, peopleDSN := database(t)
		_, decisionDSN := database(t)
		people := decisionLedgerTestStore(t, peopleDSN)
		decision := decisionLedgerTestStore(t, decisionDSN)
		tenant := "tenant.decision-pending"
		principal, verified, manager := seedDecisionAdoptionAuthority(t, people, tenant, now)
		unbound := unboundDecisionService(decision, principal.Participant)
		decisionLedgerTestApply(t, ctx, unbound, principal.Participant, decisionStructuredIntent("decision:proposal", "Proposal", "proposal", map[string]interface{}{"summary": "A proposal"}))
		position, err := decision.ResolveAsOf(ctx, domain.AsOf{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decision.DB().ExecContext(ctx, `INSERT INTO operations(seq, op_id, actor_id, capabilities, plan_id, plan_hash, class, changes_json) VALUES($1, 'op:pending-validator', $2, '[]', 'plan:pending', 'hash', 0, '[{"kind":"ActivateValidator","payload":{"from":"","to":"garden.decision.graph.v1"}}]')`, position+1, principal.Participant); err != nil {
			t.Fatal(err)
		}
		if err := foundation.AdoptDecision(verified, people, decision, tenant, principal.Participant, manager, clock); err == nil {
			t.Fatal("Decision Ledger with pending validator context adopted")
		}
	})

	t.Run("cross-tenant provenance", func(t *testing.T) {
		_, peopleADS := database(t)
		_, peopleBDS := database(t)
		_, decisionDS := database(t)
		peopleA := decisionLedgerTestStore(t, peopleADS)
		peopleB := decisionLedgerTestStore(t, peopleBDS)
		decision := decisionLedgerTestStore(t, decisionDS)
		tenantA, tenantB := "tenant.decision-a", "tenant.decision-b"
		_, verifiedA, managerA := seedDecisionAdoptionAuthority(t, peopleA, tenantA, now)
		author := governance.Participant{ID: "person:tenant-a-author", Title: "Tenant A author"}
		if _, err := governance.ManageParticipant(verifiedA, peopleA, tenantA, managerA, decisionledger.LedgerID, "create", author, clock); err != nil {
			t.Fatal(err)
		}
		authorService := unboundDecisionService(decision, author.ID)
		decisionLedgerTestApply(t, ctx, authorService, author.ID, decisionStructuredIntent("decision:proposal", "Proposal", "proposal", map[string]interface{}{"summary": "Tenant A decision"}))
		principalB, verifiedB, managerB := seedDecisionAdoptionAuthority(t, peopleB, tenantB, now)
		if err := foundation.AdoptDecision(verifiedB, peopleB, decision, tenantB, principalB.Participant, managerB, clock); err == nil {
			t.Fatal("Decision Ledger was adopted under another tenant")
		}
		var identities int
		if err := decision.DB().QueryRowContext(ctx, `SELECT count(*) FROM garden_ledger_identity`).Scan(&identities); err != nil || identities != 0 {
			t.Fatalf("cross-tenant adoption established identity: %d %v", identities, err)
		}
	})

	t.Run("concurrent adoption binds exactly once", func(t *testing.T) {
		_, peopleDSN := database(t)
		_, decisionDSN := database(t)
		people := decisionLedgerTestStore(t, peopleDSN)
		decision := decisionLedgerTestStore(t, decisionDSN)
		tenant := "tenant.decision-race"
		principal, verified, manager := seedDecisionAdoptionAuthority(t, people, tenant, now)
		unbound := unboundDecisionService(decision, principal.Participant)
		decisionLedgerTestApply(t, ctx, unbound, principal.Participant, decisionStructuredIntent("decision:proposal", "Proposal", "proposal", map[string]interface{}{"summary": "A proposal"}))
		before := decisionLedgerOperationFingerprint(t, decision)
		results := make([]error, 2)
		var wg sync.WaitGroup
		for i := range results {
			wg.Add(1)
			go func(index int) {
				defer wg.Done()
				results[index] = foundation.AdoptDecision(verified, people, decision, tenant, principal.Participant, manager, clock)
			}(i)
		}
		wg.Wait()
		succeeded := 0
		for _, err := range results {
			if err == nil {
				succeeded++
			}
		}
		if succeeded != 1 {
			t.Fatalf("concurrent adoption outcomes: %v", results)
		}
		if err := ledgeridentity.Require(ctx, decision, ledgeridentity.Identity{Tenant: tenant, Ledger: decisionledger.LedgerID, Validator: decisionledger.ValidatorID}); err != nil {
			t.Fatal(err)
		}
		if decisionLedgerOperationFingerprint(t, decision) != before {
			t.Fatal("concurrent adoption altered historical operations")
		}
	})
}
