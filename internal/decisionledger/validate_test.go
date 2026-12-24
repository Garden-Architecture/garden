package decisionledger

import (
	"context"
	"strings"
	"testing"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

type graphTx struct {
	store.Tx
	nodes []domain.Node
	links []domain.Link
	prior map[string]*domain.Node
}

func (tx graphTx) ActiveGraph(context.Context) ([]domain.Node, []domain.Link, error) {
	return tx.nodes, tx.links, nil
}

func (tx graphTx) GetNode(_ context.Context, id string, _ int64) (*domain.Node, error) {
	node, ok := tx.prior[id]
	if !ok {
		return nil, store.ErrEntityNotVisible
	}
	return node, nil
}

func structured(id, kind string, data map[string]interface{}) domain.Node {
	return domain.Node{ID: id, Title: strings.ToUpper(kind), Meta: map[string]interface{}{
		"ledger_id": LedgerID, "schema_version": "1.0.0", "resource_type": kind, "data": data,
	}}
}

func governanceNode(id, title string, meta map[string]interface{}) domain.Node {
	return domain.Node{ID: id, Title: title, Meta: meta}
}

func validate(t *testing.T, nodes []domain.Node, links []domain.Link) error {
	t.Helper()
	return Validator("tenant:a")(context.Background(), graphTx{nodes: nodes, links: links}, domain.Plan{})
}

func TestValidatorAcceptsExistingDecisionRecordsAndRelationships(t *testing.T) {
	hash := strings.Repeat("a", 64)
	nodes := []domain.Node{
		structured("decision:proposal", "proposal", map[string]interface{}{"summary": "A proposal", "desiredChange": "Change", "options": []interface{}{"option:one"}, "provenance": map[string]interface{}{"source": "test"}}),
		structured("decision:option", "option", map[string]interface{}{"summary": "An option", "proposalAddress": "decision:proposal", "assumptions": []interface{}{"assumption"}}),
		structured("decision:plan", "plan", map[string]interface{}{"summary": "A plan", "proposalAddress": "decision:proposal", "planHash": hash, "expiresAt": "2026-12-24T10:00:00Z", "operations": []interface{}{map[string]interface{}{"kind": "CreateNode"}}}),
		structured("decision:recommendation", "recommendation", map[string]interface{}{"summary": "A recommendation", "planAddress": "decision:plan", "recommendedOption": "decision:option"}),
		structured("decision:resolution", "resolution", map[string]interface{}{"summary": "A resolution", "planAddress": "decision:plan", "planHash": hash, "outcome": "approved", "conditions": []interface{}{"condition one"}, "authorityReport": "authority", "policyReport": "policy", "reason": "supported", "provenance": map[string]interface{}{}}),
		structured("decision:resolution:minimal", "resolution", map[string]interface{}{"summary": "Existing minimal record"}),
		structured("decision:dissent", "dissent", map[string]interface{}{"summary": "Dissent", "resolutionAddress": "decision:resolution", "participantAddress": "person:one", "reason": "not supported"}),
		structured("decision:evidence", "evidence", map[string]interface{}{"summary": "Evidence", "resolutionAddress": "decision:resolution", "implementationAddress": ""}),
		structured("decision:reversal", "reversal", map[string]interface{}{"summary": "Reversal", "resolutionAddress": "decision:resolution", "reason": "new evidence", "supersedingResolutionAddress": ""}),
		governanceNode("decision:approval", "Approved plan", map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_id": "plan:one", "plan_hash": hash, "approver": "person:approver", "executor": "person:executor", "authority_version": "grant:execute", "target_ledger": "product", "approval_grant": "grant:approve", "expires_at": "2026-12-24T10:05:00Z"}),
		governanceNode("decision:approval-legacy", "Approved plan", map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_id": "plan:one", "plan_hash": hash, "approver": "person:approver", "executor": "person:executor", "authority_version": "grant:execute", "expires_at": "2026-12-24T10:05:00Z"}),
		governanceNode("decision:approval-observation-legacy", "Approved plan", map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_id": "plan:one", "plan_hash": hash, "approver": "person:approver", "executor": "person:executor", "authority_version": "grant:execute"}),
		governanceNode("decision:observed", "Observed outcome", map[string]interface{}{"kind": "observed-outcome", "plan_id": "plan:one", "plan_hash": hash, "effect_operation": "op:one", "target_ledger": "product", "observed_by": "person:observer", "observation_authority": "grant:observe", "observed_type": "historical-node-state"}),
		governanceNode("decision:observed-legacy", "Observed outcome", map[string]interface{}{"kind": "observed-outcome", "plan_id": "plan:one", "effect_operation": "op:one", "approval_id": "decision:approval"}),
		governanceNode("decision:evidence-reference", "Decision evidence reference", map[string]interface{}{"kind": "decision-evidence-reference", "decision_id": "decision:approval", "decision_position": float64(3), "content_ledger": "content", "evidence_id": "content:evidence:one", "evidence_version": "v1", "content_position": float64(8), "recorded_by": "person:recorder", "observation_authority": "grant:observe-content"}),
	}
	links := []domain.Link{
		{ID: "link:decides", FromNodeID: "decision:recommendation", ToNodeID: "decision:plan", Type: "decides"},
		{ID: "link:implements", FromNodeID: "decision:resolution", ToNodeID: "decision:plan", Type: "implements"},
		{ID: "link:evidenced-by", FromNodeID: "decision:resolution", ToNodeID: "decision:evidence", Type: "evidenced-by"},
		{ID: "link:supersedes", FromNodeID: "decision:reversal", ToNodeID: "decision:resolution", Type: "supersedes"},
		{ID: "link:decision-evidenced-by-content", FromNodeID: "decision:resolution", ToNodeID: "content:evidence:one", Type: "evidenced-by"},
		{ID: "link:decision-decides-product", FromNodeID: "decision:resolution", ToNodeID: "product:goal:one", Type: "decides"},
		{ID: "link:external-supersedes-decision", FromNodeID: "decision:prior", ToNodeID: "decision:resolution", Type: "supersedes"},
	}
	if err := validate(t, nodes, links); err != nil {
		t.Fatal(err)
	}
	if err := Validator("tenant:a")(context.Background(), graphTx{nodes: nodes, links: links}, domain.Plan{Expanded: nil}); err != nil {
		t.Fatal(err)
	}
	if err := Validator(" ")(context.Background(), graphTx{}, domain.Plan{}); err == nil {
		t.Fatal("empty tenant accepted")
	}
}

func TestValidatorRejectsForeignAndMalformedDecisionRecords(t *testing.T) {
	tests := []struct {
		name string
		node domain.Node
	}{
		{"foreign ledger", domain.Node{ID: "decision:foreign", Title: "Foreign", Meta: map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "resolution", "data": map[string]interface{}{"summary": "foreign"}}}},
		{"wrong schema", domain.Node{ID: "decision:schema", Title: "Schema", Meta: map[string]interface{}{"ledger_id": LedgerID, "schema_version": "2.0.0", "resource_type": "resolution", "data": map[string]interface{}{"summary": "schema"}}}},
		{"unknown resource type", domain.Node{ID: "decision:type", Title: "Type", Meta: map[string]interface{}{"ledger_id": LedgerID, "schema_version": "1.0.0", "resource_type": "note", "data": map[string]interface{}{"summary": "type"}}}},
		{"missing resource type", domain.Node{ID: "decision:missing-type", Title: "Missing", Meta: map[string]interface{}{"ledger_id": LedgerID, "schema_version": "1.0.0", "data": map[string]interface{}{"summary": "missing"}}}},
		{"data not object", domain.Node{ID: "decision:data", Title: "Data", Meta: map[string]interface{}{"ledger_id": LedgerID, "schema_version": "1.0.0", "resource_type": "resolution", "data": "invalid"}}},
		{"empty summary", structured("decision:empty-summary", "resolution", map[string]interface{}{"summary": " "})},
		{"invalid outcome", structured("decision:outcome", "resolution", map[string]interface{}{"summary": "x", "outcome": 7})},
		{"empty outcome", structured("decision:outcome-empty", "resolution", map[string]interface{}{"summary": "x", "outcome": " "})},
		{"invalid plan hash", structured("decision:hash", "plan", map[string]interface{}{"summary": "x", "planHash": 7})},
		{"invalid expiry", structured("decision:expiry", "plan", map[string]interface{}{"summary": "x", "expiresAt": "tomorrow"})},
		{"invalid options", structured("decision:options", "proposal", map[string]interface{}{"summary": "x", "options": "option"})},
		{"invalid operations", structured("decision:operations", "plan", map[string]interface{}{"summary": "x", "operations": []interface{}{"not-object"}})},
		{"invalid provenance", structured("decision:provenance", "resolution", map[string]interface{}{"summary": "x", "provenance": "not-object"})},
		{"unknown governance kind", governanceNode("decision:unknown", "Unknown", map[string]interface{}{"kind": "other-kind"})},
		{"plan approval outcome", governanceNode("decision:approval", "Approval", map[string]interface{}{"kind": "plan-approval", "outcome": "rejected", "plan_id": "plan:one", "plan_hash": "hash", "approver": "person:a", "executor": "person:b", "authority_version": "v1", "expires_at": "2026-12-24T10:05:00Z"})},
		{"plan approval missing plan", governanceNode("decision:approval", "Approval", map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_hash": "hash", "approver": "person:a", "executor": "person:b", "authority_version": "v1", "expires_at": "2026-12-24T10:05:00Z"})},
		{"plan approval expiry", governanceNode("decision:approval", "Approval", map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_id": "plan:one", "plan_hash": "hash", "approver": "person:a", "executor": "person:b", "authority_version": "v1", "expires_at": "later"})},
		{"observed missing effect", governanceNode("decision:observed", "Observed", map[string]interface{}{"kind": "observed-outcome", "plan_id": "plan:one"})},
		{"observed invalid type", governanceNode("decision:observed", "Observed", map[string]interface{}{"kind": "observed-outcome", "plan_id": "plan:one", "effect_operation": "op:one", "observed_type": "guess"})},
		{"evidence cross ledger", governanceNode("decision:evidence-reference", "Reference", map[string]interface{}{"kind": "decision-evidence-reference", "decision_id": "decision:one", "decision_position": float64(1), "content_ledger": "product", "evidence_id": "evidence:one", "evidence_version": "v1", "content_position": float64(2)})},
		{"evidence negative position", governanceNode("decision:evidence-reference", "Reference", map[string]interface{}{"kind": "decision-evidence-reference", "decision_id": "decision:one", "decision_position": float64(-1), "content_ledger": "content", "evidence_id": "evidence:one", "evidence_version": "v1", "content_position": float64(2)})},
		{"evidence fractional position", governanceNode("decision:evidence-reference", "Reference", map[string]interface{}{"kind": "decision-evidence-reference", "decision_id": "decision:one", "decision_position": float64(1.5), "content_ledger": "content", "evidence_id": "evidence:one", "evidence_version": "v1", "content_position": float64(2)})},
		{"evidence missing version", governanceNode("decision:evidence-reference", "Reference", map[string]interface{}{"kind": "decision-evidence-reference", "decision_id": "decision:one", "decision_position": float64(1), "content_ledger": "content", "evidence_id": "evidence:one", "content_position": float64(2)})},
		{"genesis owner", governanceNode("person:owner", "Owner", map[string]interface{}{"kind": "genesis-owner", "tenant_id": "tenant:a", "ledger_id": "decision"})},
		{"empty title", domain.Node{ID: "decision:no-title", Title: "", Meta: map[string]interface{}{"ledger_id": LedgerID, "schema_version": "1.0.0", "resource_type": "resolution", "data": map[string]interface{}{"summary": "x"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validate(t, []domain.Node{tt.node}, nil); err == nil {
				t.Fatal("malformed or foreign Decision record accepted")
			}
		})
	}
}

func TestValidatorAcceptsOptionalEmptyStringsFromExistingDecisionSchemas(t *testing.T) {
	nodes := []domain.Node{
		structured("decision:recommendation", "recommendation", map[string]interface{}{"summary": "Recommendation", "planAddress": "", "recommendedOption": ""}),
		structured("decision:dissent", "dissent", map[string]interface{}{"summary": "Dissent", "resolutionAddress": "", "participantAddress": "", "reason": ""}),
		structured("decision:resolution", "resolution", map[string]interface{}{"summary": "Resolution", "outcome": "approved", "conditions": []interface{}{""}, "authorityReport": "", "policyReport": ""}),
		governanceNode("decision:approval", "Approved plan", map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_id": "plan:one", "plan_hash": "sha256:one", "approver": "person:approver", "executor": "person:executor", "target_ledger": "", "reason": ""}),
	}
	if err := validate(t, nodes, nil); err != nil {
		t.Fatal(err)
	}
}

func TestValidatorRejectsUnsupportedChangesAndNodeTypeMutation(t *testing.T) {
	for _, change := range []domain.Change{
		{Kind: domain.ChangeCreateMaterial},
		{Kind: domain.ChangeCreateRoleAssignment},
		{Kind: domain.ChangeActivateValidator},
	} {
		if err := Validator("tenant:a")(context.Background(), graphTx{}, domain.Plan{Expanded: []domain.Change{change}}); err == nil {
			t.Fatalf("unsupported change %s accepted", change.Kind)
		}
	}
	prior := structured("decision:one", "resolution", map[string]interface{}{"summary": "before"})
	tx := graphTx{
		prior: map[string]*domain.Node{"decision:one": &prior},
		nodes: []domain.Node{structured("decision:one", "resolution", map[string]interface{}{"summary": "after"})},
	}
	asof := int64(0)
	amend := domain.Plan{AsOfSeq: &asof, Expanded: []domain.Change{{Kind: domain.ChangeAmendNode, Payload: map[string]interface{}{"node_id": "decision:one", "meta": map[string]interface{}{"ledger_id": LedgerID, "schema_version": "1.0.0", "resource_type": "resolution", "data": map[string]interface{}{"summary": "after"}}}}}}
	if err := Validator("tenant:a")(context.Background(), tx, amend); err != nil {
		t.Fatal(err)
	}
	amend.Expanded[0].Payload["meta"] = map[string]interface{}{"ledger_id": LedgerID, "schema_version": "1.0.0", "resource_type": "proposal", "data": map[string]interface{}{"summary": "after"}}
	if err := Validator("tenant:a")(context.Background(), tx, amend); err == nil {
		t.Fatal("Decision node type change accepted")
	}
	amend.AsOfSeq = nil
	if err := Validator("tenant:a")(context.Background(), tx, amend); err == nil {
		t.Fatal("amendment without prior position accepted")
	}
	missing := domain.Plan{AsOfSeq: &asof, Expanded: []domain.Change{{Kind: domain.ChangeAmendNode, Payload: map[string]interface{}{"node_id": "decision:missing", "meta": map[string]interface{}{"ledger_id": LedgerID, "schema_version": "1.0.0", "resource_type": "resolution", "data": map[string]interface{}{"summary": "after"}}}}}}
	if err := Validator("tenant:a")(context.Background(), tx, missing); err == nil {
		t.Fatal("amendment of missing Decision node accepted")
	}
}

func TestValidatorRejectsUnsupportedDecisionRelationships(t *testing.T) {
	nodes := []domain.Node{
		structured("decision:one", "resolution", map[string]interface{}{"summary": "one"}),
		structured("decision:two", "plan", map[string]interface{}{"summary": "two"}),
	}
	for _, link := range []domain.Link{
		{ID: "link:one", FromNodeID: "decision:one", ToNodeID: "decision:two", Type: "contains"},
		{ID: "link:two", FromNodeID: "product:goal", ToNodeID: "content:evidence", Type: "decides"},
		{ID: "link:three", FromNodeID: "decision:one", ToNodeID: "decision:one", Type: "decides"},
		{ID: "", FromNodeID: "decision:one", ToNodeID: "decision:two", Type: "decides"},
		{ID: "link:empty-source", FromNodeID: "", ToNodeID: "decision:two", Type: "decides"},
	} {
		if err := validate(t, nodes, []domain.Link{link}); err == nil {
			t.Fatalf("invalid Decision relationship %+v accepted", link)
		}
	}
}
