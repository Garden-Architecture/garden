package decisionledger

import (
	"strings"
	"testing"

	"garden.local/architecture/internal/domain"
)

func historyOperation(seq int64, actor string, changes ...domain.Change) domain.Operation {
	return domain.Operation{ID: "op:" + strings.Repeat("a", int(seq)), Seq: seq, ActorID: actor, Changes: changes}
}

func createNodeChange(id, title string, meta map[string]interface{}) domain.Change {
	return domain.Change{Kind: domain.ChangeCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": meta}}
}

func createLinkChange(id, from, to, kind string) domain.Change {
	return domain.Change{Kind: domain.ChangeCreateLink, Payload: map[string]interface{}{"link_id": id, "from_node_id": from, "to_node_id": to, "type": kind}}
}

func TestInspectHistoryAcceptsDecisionRecordsAndReturnsAuthorityClaims(t *testing.T) {
	hash := strings.Repeat("a", 64)
	operations := []domain.Operation{
		historyOperation(1, "person:author", createNodeChange("decision:proposal", "Proposal", map[string]interface{}{"ledger_id": LedgerID, "schema_version": "1.0.0", "resource_type": "proposal", "data": map[string]interface{}{"summary": "A proposal"}})),
		historyOperation(2, "person:author", createNodeChange("decision:approval", "Approved plan", map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_id": "plan:one", "plan_hash": hash, "approver": "person:author", "executor": "person:executor", "target_ledger": "product", "approval_grant": "grant:approve"})),
		historyOperation(3, "person:observer", createNodeChange("decision:observed", "Observed outcome", map[string]interface{}{"kind": "observed-outcome", "plan_id": "plan:one", "effect_operation": "op:one", "target_ledger": "product", "observed_by": "person:observer", "observation_authority": "grant:observe"})),
		historyOperation(4, "person:recorder", createNodeChange("decision:evidence", "Decision evidence reference", map[string]interface{}{"kind": "decision-evidence-reference", "decision_id": "decision:approval", "decision_position": float64(2), "content_ledger": "content", "evidence_id": "content:evidence:one", "evidence_version": "v1", "content_position": float64(1), "recorded_by": "person:recorder", "observation_authority": "grant:observe-content"})),
		historyOperation(5, "person:author", createLinkChange("link:decides", "decision:approval", "product:goal:one", "decides")),
	}
	references, err := InspectHistory(operations)
	if err != nil {
		t.Fatal(err)
	}
	if len(references) != 3 {
		t.Fatalf("expected three authority claims, got %+v", references)
	}
	expected := []HistoryReference{
		{Seq: 2, NodeID: "decision:approval", Kind: "plan-approval", Actor: "person:author", Grant: "grant:approve", Subject: "person:author", Permission: "approve", Target: "product"},
		{Seq: 3, NodeID: "decision:observed", Kind: "observed-outcome", Actor: "person:observer", Grant: "grant:observe", Subject: "person:observer", Permission: "observe", Target: "product"},
		{Seq: 4, NodeID: "decision:evidence", Kind: "decision-evidence-reference", Actor: "person:recorder", Grant: "grant:observe-content", Subject: "person:recorder", Permission: "observe", Target: "content"},
	}
	for i := range expected {
		if references[i] != expected[i] {
			t.Fatalf("reference %d: got %+v, expected %+v", i, references[i], expected[i])
		}
	}
}

func TestInspectHistorySupportsLegacyRecordsWithoutAuthorityClaims(t *testing.T) {
	operations := []domain.Operation{
		historyOperation(1, "person:author", createNodeChange("decision:approval-legacy", "Approved plan", map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_id": "plan:one", "plan_hash": "hash", "approver": "person:author", "executor": "person:executor"})),
		historyOperation(2, "person:observer", createNodeChange("decision:observed-legacy", "Observed outcome", map[string]interface{}{"kind": "observed-outcome", "plan_id": "plan:one", "effect_operation": "op:one"})),
	}
	references, err := InspectHistory(operations)
	if err != nil {
		t.Fatal(err)
	}
	if len(references) != 0 {
		t.Fatalf("legacy records unexpectedly produced authority claims: %+v", references)
	}
}

func TestInspectHistoryRejectsForeignOrUnverifiableHistory(t *testing.T) {
	decision := createNodeChange("decision:one", "Resolution", map[string]interface{}{"ledger_id": LedgerID, "schema_version": "1.0.0", "resource_type": "resolution", "data": map[string]interface{}{"summary": "one"}})
	approval := func(meta map[string]interface{}) domain.Change {
		return createNodeChange("decision:approval", "Approved plan", meta)
	}
	baseApproval := map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_id": "plan:one", "plan_hash": "hash", "approver": "person:author", "executor": "person:executor", "target_ledger": "product", "approval_grant": "grant:approve"}
	with := func(key string, value interface{}) map[string]interface{} {
		meta := map[string]interface{}{}
		for k, v := range baseApproval {
			meta[k] = v
		}
		meta[key] = value
		return meta
	}
	for _, tc := range []struct {
		name string
		ops  []domain.Operation
	}{
		{"empty history", nil},
		{"foreign node", []domain.Operation{historyOperation(1, "person:author", createNodeChange("product:one", "Product", map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "product", "data": map[string]interface{}{"description": "foreign"}}))}},
		{"material change", []domain.Operation{historyOperation(1, "person:author", domain.Change{Kind: domain.ChangeCreateMaterial, Payload: map[string]interface{}{"material_id": "material:one", "node_id": "decision:one", "content_ref": "ref"}})}},
		{"role change", []domain.Operation{historyOperation(1, "person:author", domain.Change{Kind: domain.ChangeCreateRoleAssignment, Payload: map[string]interface{}{"node_id": "decision:one", "role": "owner"}})}},
		{"validator transition", []domain.Operation{historyOperation(1, "person:author", domain.Change{Kind: domain.ChangeActivateValidator, Payload: map[string]interface{}{"from": "", "to": ValidatorID}})}},
		{"validator context", []domain.Operation{{ID: "op:1", Seq: 1, ActorID: "person:author", ValidatorID: ValidatorID, Changes: []domain.Change{decision}}}},
		{"non-monotonic sequence", []domain.Operation{historyOperation(2, "person:author", decision), historyOperation(1, "person:author", decision)}},
		{"missing actor", []domain.Operation{historyOperation(1, "", decision)}},
		{"foreign relationship", []domain.Operation{historyOperation(1, "person:author", decision), historyOperation(2, "person:author", createLinkChange("link:one", "decision:one", "product:one", "contains"))}},
		{"relationship without Decision endpoint", []domain.Operation{historyOperation(1, "person:author", decision), historyOperation(2, "person:author", createLinkChange("link:one", "product:one", "content:one", "decides"))}},
		{"retire unknown node", []domain.Operation{historyOperation(1, "person:author", domain.Change{Kind: domain.ChangeRetireNode, Payload: map[string]interface{}{"node_id": "decision:missing"}})}},
		{"amend without prior node", []domain.Operation{historyOperation(1, "person:author", domain.Change{Kind: domain.ChangeAmendNode, Payload: map[string]interface{}{"node_id": "decision:one", "title": "Resolution", "meta": map[string]interface{}{"ledger_id": LedgerID, "schema_version": "1.0.0", "resource_type": "resolution", "data": map[string]interface{}{"summary": "one"}}}})}},
		{"unverifiable approval grant", []domain.Operation{historyOperation(1, "person:author", approval(with("approval_grant", "")))}},
		{"approval actor mismatch", []domain.Operation{historyOperation(1, "person:other", approval(with("approver", "person:author")))}},
		{"approval target missing", []domain.Operation{historyOperation(1, "person:author", approval(with("target_ledger", "")))}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := InspectHistory(tc.ops); err == nil {
				t.Fatal("foreign or unverifiable Decision history accepted")
			}
		})
	}
}
