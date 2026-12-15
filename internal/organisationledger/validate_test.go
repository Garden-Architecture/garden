package organisationledger

import (
	"context"
	"testing"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

type graphTx struct {
	store.Tx
	nodes     []domain.Node
	links     []domain.Link
	materials []domain.Material
}

func (tx graphTx) ActiveGraph(context.Context) ([]domain.Node, []domain.Link, error) {
	return tx.nodes, tx.links, nil
}
func (tx graphTx) ActiveMaterials(context.Context) ([]domain.Material, error) {
	return tx.materials, nil
}

func TestDomainSemanticsAndQualifiedAssertions(t *testing.T) {
	ref := func(ledger, id string) map[string]interface{} {
		return map[string]interface{}{"tenant": "garden:a", "ledger": ledger, "id": id}
	}
	tests := []struct {
		name, kind string
		data       map[string]interface{}
		valid      bool
	}{
		{"organisation", "organisation", map[string]interface{}{"purpose": "Support meaningful work"}, true},
		{"goal", "organisation-goal", map[string]interface{}{"outcome": "People understand their context", "measures": []interface{}{"Participants can find relevant information"}}, true},
		{"goal with description", "organisation-goal", map[string]interface{}{"outcome": "A useful outcome", "description": "Scope of the outcome"}, true},
		{"empty goal description", "organisation-goal", map[string]interface{}{"outcome": "A useful outcome", "description": " "}, false},
		{"goal missing outcome", "organisation-goal", map[string]interface{}{}, false},
		{"goal relation", "relationship", map[string]interface{}{"type": "contributes-to", "from": ref("organisation", "goal:a"), "to": ref("organisation", "goal:b")}, true},
		{"expectation", "relationship", map[string]interface{}{"type": "expects-product", "from": ref("organisation", "goal:a"), "to": ref("product", "product:b")}, true},
		{"no foreign substitution", "relationship", map[string]interface{}{"type": "contributes-to", "from": ref("organisation", "goal:a"), "to": ref("product", "product:b")}, false},
		{"foreign source", "relationship", map[string]interface{}{"type": "expects-product", "from": ref("product", "product:b"), "to": ref("product", "product:b")}, false},
		{"unqualified endpoint", "relationship", map[string]interface{}{"type": "contributes-to", "from": map[string]interface{}{"id": "a"}, "to": ref("organisation", "goal:b")}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateData(tt.kind, tt.data)
			if (err == nil) != tt.valid {
				t.Fatalf("valid=%v error=%v", tt.valid, err)
			}
		})
	}
}

func TestValidationDoesNotRequireForeignEndpointCopy(t *testing.T) {
	goal := domain.Node{ID: "goal:local", Title: "Goal", Meta: map[string]interface{}{"ledger_id": "organisation", "resource_type": "organisation-goal", "schema_version": "1.0.0", "data": map[string]interface{}{"outcome": "An outcome"}}}
	relation := domain.Node{ID: "relationship:one", Title: "Product expectation", Meta: map[string]interface{}{"ledger_id": "organisation", "resource_type": "relationship", "schema_version": "1.0.0", "data": map[string]interface{}{"type": "expects-product", "from": map[string]interface{}{"tenant": "tenant:a", "ledger": "organisation", "id": "goal:local"}, "to": map[string]interface{}{"tenant": "tenant:b", "ledger": "product", "id": "product:unavailable"}}}}
	tx := graphTx{nodes: []domain.Node{goal, relation}}
	if err := Validator("tenant:a")(context.Background(), tx, domain.Plan{}); err != nil {
		t.Fatal(err)
	}
	if err := Validator("tenant:other")(context.Background(), tx, domain.Plan{}); err == nil {
		t.Fatal("accepted a foreign source authority")
	}
	tx.nodes = []domain.Node{relation}
	if err := Validator("tenant:a")(context.Background(), tx, domain.Plan{}); err == nil {
		t.Fatal("accepted an assertion without a local source")
	}
}
