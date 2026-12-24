package productledger

import (
	"context"
	"errors"
	"testing"

	"garden.local/architecture/internal/domain"
)

type membershipFixture struct {
	nodes    map[string]*domain.Node
	links    map[string][]domain.Link
	position int64
	fail     bool
}

func (f membershipFixture) GetNode(_ context.Context, id string, position int64) (*domain.Node, error) {
	if f.fail || position != f.position || f.nodes[id] == nil {
		return nil, errors.New("unavailable")
	}
	return f.nodes[id], nil
}
func (f membershipFixture) GetLinksTo(_ context.Context, id string, _ *string, kind *string, position int64) ([]domain.Link, error) {
	if f.fail || position != f.position || kind == nil || *kind != "contains" {
		return nil, errors.New("unavailable")
	}
	return f.links[id], nil
}
func membershipNode(id, kind string) *domain.Node {
	return &domain.Node{ID: id, Meta: map[string]interface{}{"ledger_id": "product", "resource_type": kind}}
}
func membershipFixtureForTest() membershipFixture {
	return membershipFixture{position: 17, nodes: map[string]*domain.Node{"p": membershipNode("p", "product"), "other": membershipNode("other", "product"), "g": membershipNode("g", "goal"), "j": membershipNode("j", "job"), "w": membershipNode("w", "work-item"), "foreign": membershipNode("foreign", "goal")}, links: map[string][]domain.Link{
		"g": {{FromNodeID: "p", ToNodeID: "g", Type: "contains"}}, "j": {{FromNodeID: "g", ToNodeID: "j", Type: "contains"}}, "w": {{FromNodeID: "j", ToNodeID: "w", Type: "contains"}}, "foreign": {{FromNodeID: "other", ToNodeID: "foreign", Type: "contains"}},
	}}
}
func TestProductMembershipUsesStructuralLineageAtOnePosition(t *testing.T) {
	f := membershipFixtureForTest()
	for _, id := range []string{"p", "g", "j", "w"} {
		ok, err := IsProductMember(context.Background(), f, "p", id, 17)
		if err != nil || !ok {
			t.Fatalf("%s: %v %v", id, ok, err)
		}
	}
	for _, id := range []string{"other", "foreign"} {
		ok, err := IsProductMember(context.Background(), f, "p", id, 17)
		if err != nil || ok {
			t.Fatalf("%s: %v %v", id, ok, err)
		}
	}
	if _, err := IsProductMember(context.Background(), f, "p", "w", 18); err == nil {
		t.Fatal("mismatched position accepted")
	}
}

func TestProductSubtreeMembershipDoesNotCrossTheRootOrProduct(t *testing.T) {
	f := membershipFixtureForTest()
	for _, tc := range []struct {
		root, node string
		want       bool
	}{
		{"g", "g", true}, {"g", "j", true}, {"g", "w", true}, {"j", "g", false}, {"g", "p", false}, {"g", "foreign", false}, {"foreign", "w", false},
	} {
		got, err := IsProductSubtreeMember(context.Background(), f, "p", tc.root, tc.node, 17)
		if err != nil || got != tc.want {
			t.Fatalf("root=%s node=%s: %v %v", tc.root, tc.node, got, err)
		}
	}
	delete(f.links, "w")
	if ok, err := IsProductSubtreeMember(context.Background(), f, "p", "g", "w", 17); err == nil || ok {
		t.Fatal("missing lineage accepted")
	}
}
func TestProductMembershipFailsClosedOnMissingAndMalformedHistory(t *testing.T) {
	tests := []struct {
		name   string
		change func(*membershipFixture)
	}{
		{"unavailable", func(f *membershipFixture) { f.fail = true }},
		{"missing node", func(f *membershipFixture) { delete(f.nodes, "j") }},
		{"missing parent", func(f *membershipFixture) { delete(f.links, "w") }},
		{"multiple parents", func(f *membershipFixture) { f.links["w"] = append(f.links["w"], f.links["w"][0]) }},
		{"wrong relationship", func(f *membershipFixture) { f.links["w"][0].Type = "depends-on" }},
		{"wrong destination", func(f *membershipFixture) { f.links["w"][0].ToNodeID = "other" }},
		{"wrong parent type", func(f *membershipFixture) { f.links["w"][0].FromNodeID = "g" }},
		{"wrong root authority", func(f *membershipFixture) { f.nodes["p"].Meta["ledger_id"] = "other" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := membershipFixtureForTest()
			tc.change(&f)
			if ok, err := IsProductMember(context.Background(), f, "p", "w", 17); err == nil || ok {
				t.Fatalf("invalid graph accepted: %v %v", ok, err)
			}
		})
	}
}
