package productledger

import (
	"context"
	"testing"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

type versionGraphFixture struct{ store.Tx }

func (versionGraphFixture) ActiveGraph(context.Context) ([]domain.Node, []domain.Link, error) {
	return []domain.Node{
		{ID: "product:p", Title: "Product", Meta: map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "product", "data": map[string]interface{}{"description": "Description", "purpose": "Purpose"}}},
		{ID: "version:t", Title: "Tree Version", Meta: map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "product-tree-version", "data": map[string]interface{}{"description": "Tree", "basisPosition": float64(9007199254740992)}}},
	}, []domain.Link{{ID: "link:v", FromNodeID: "product:p", ToNodeID: "version:t", Type: "has-version"}}, nil
}
func (versionGraphFixture) GetNode(context.Context, string, int64) (*domain.Node, error) {
	return &domain.Node{Meta: map[string]interface{}{"resource_type": "product"}}, nil
}
func (versionGraphFixture) ActiveMaterials(context.Context) ([]domain.Material, error) {
	return nil, nil
}
func TestVersionedValidatorIdentityPreservesEarlierPositionRules(t *testing.T) {
	pos := int64(9007199254740994)
	p := domain.Plan{AsOfSeq: &pos}
	if err := ValidateLegacyVersionedEffect(context.Background(), versionGraphFixture{}, p); err != nil {
		t.Fatalf("legacy v2 changed: %v", err)
	}
	if err := ValidateVersionedEffect(context.Background(), versionGraphFixture{}, p); err == nil {
		t.Fatal("v2.1 accepted unsafe integer position")
	}
	if LegacyVersionValidatorID == VersionValidatorID {
		t.Fatal("different rules share an identity")
	}
}
