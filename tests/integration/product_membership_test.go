package integration

import (
	"context"
	"testing"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
)

// This tests the membership helper against real recorded history. The fixture
// authorizer does not demonstrate disclosure authority or an operational API.
func TestProductMembershipTracksRecordedReparenting(t *testing.T) {
	_, dsn := database(t)
	ctx := context.Background()
	st, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil })
	node := func(id, kind string) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": id, "meta": map[string]interface{}{"ledger_id": "product", "resource_type": kind}}}
	}
	link := func(id, from, to string) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": id, "from_node_id": from, "to_node_id": to, "type": "contains"}}
	}
	apply := func(intents []domain.Intent) *domain.Operation {
		t.Helper()
		p, e := svc.Plan(ctx, kernel.PlanRequest{ActorID: "fixture", Intents: intents})
		if e != nil {
			t.Fatal(e)
		}
		op, e := svc.Apply(ctx, kernel.ApplyRequest{ActorID: "fixture", PlanID: p.ID, PlanHash: p.Hash})
		if e != nil {
			t.Fatal(e)
		}
		return op
	}
	first := apply([]domain.Intent{node("p1", "product"), node("p2", "product"), node("g1", "goal"), node("g2", "goal"), node("j", "job"), node("w", "work-item"), link("p1g1", "p1", "g1"), link("p2g2", "p2", "g2"), link("g1j", "g1", "j"), link("jw", "j", "w")})
	second := apply([]domain.Intent{{Kind: domain.IntentRetireLink, Payload: map[string]interface{}{"link_id": "g1j"}}, link("g2j", "g2", "j")})
	tx, err := st.OpenTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, tc := range []struct {
		product  string
		position int64
		want     bool
	}{{"p1", first.Seq, true}, {"p2", first.Seq, false}, {"p1", second.Seq, false}, {"p2", second.Seq, true}} {
		got, e := productledger.IsProductMember(ctx, tx, tc.product, "w", tc.position)
		if e != nil || got != tc.want {
			t.Fatalf("product %s at %d: got %v, error %v", tc.product, tc.position, got, e)
		}
	}
}
