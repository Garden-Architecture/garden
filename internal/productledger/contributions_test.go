package productledger

import (
	"context"
	"testing"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

type contributionFixture struct {
	store.Tx
	nodes []domain.Node
}

func (f contributionFixture) ActiveGraph(context.Context) ([]domain.Node, []domain.Link, error) {
	return f.nodes, nil, nil
}
func (f contributionFixture) ActiveMaterials(context.Context) ([]domain.Material, error) {
	return nil, nil
}

func TestProductContributionIsQualifiedAndSourceOwned(t *testing.T) {
	product := domain.Node{ID: "product:a", Title: "Product", Meta: map[string]interface{}{"ledger_id": "product", "resource_type": "product", "schema_version": "1.0.0", "data": map[string]interface{}{"description": "Description", "purpose": "Purpose"}}}
	from := map[string]interface{}{"tenant": "tenant:a", "ledger": "product", "id": "product:a"}
	to := map[string]interface{}{"tenant": "tenant:b", "ledger": "organisation", "id": "goal:remote"}
	contribution := domain.Node{ID: "contribution:a", Title: "Contribution", Meta: map[string]interface{}{"ledger_id": "product", "resource_type": "product-contribution", "schema_version": "1.0.0", "data": map[string]interface{}{"type": "contributes-to", "from": from, "to": to}}}
	pos := int64(0)
	plan := domain.Plan{AsOfSeq: &pos}
	fixture := contributionFixture{nodes: []domain.Node{product, contribution}}
	if err := ContributionValidator("tenant:a")(context.Background(), fixture, plan); err != nil {
		t.Fatal(err)
	}
	if err := ContributionValidator("tenant:other")(context.Background(), fixture, plan); err == nil {
		t.Fatal("accepted foreign source")
	}
	to["ledger"] = "product"
	if err := ContributionValidator("tenant:a")(context.Background(), fixture, plan); err == nil {
		t.Fatal("accepted non-Organisation target")
	}
}
