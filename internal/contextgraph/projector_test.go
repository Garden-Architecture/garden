package contextgraph

import (
	"fmt"
	"garden.local/architecture/internal/domain"
	"testing"
)

func operation(id string, seq int64, changes ...domain.Change) domain.Operation {
	return domain.Operation{ID: id, Seq: seq, ActorID: "person:test", PlanID: "plan:" + id, PlanHash: "hash:" + id, Changes: changes}
}
func change(kind string, payload map[string]interface{}) domain.Change {
	return domain.Change{Kind: kind, Payload: payload}
}
func TestAtomicGraphMembershipAndReplay(t *testing.T) {
	g := New()
	first := operation("op:1", 1,
		change(domain.ChangeCreateNode, map[string]interface{}{"node_id": "root", "title": "Root"}),
		change(domain.ChangeCreateNode, map[string]interface{}{"node_id": "a", "title": "A", "meta": map[string]interface{}{"key": "original"}}),
		change(domain.ChangeCreateNode, map[string]interface{}{"node_id": "b", "title": "B"}),
		change(domain.ChangeCreateLink, map[string]interface{}{"link_id": "ra", "from_node_id": "root", "to_node_id": "a", "type": "contains"}),
		change(domain.ChangeCreateMaterial, map[string]interface{}{"material_id": "m", "node_id": "a", "content_ref": "https://example.invalid/evidence"}))
	if err := g.Apply(first); err != nil {
		t.Fatal(err)
	}
	one, err := g.Select("root", "contains", 10)
	if err != nil || len(one.Nodes) != 2 || len(one.Relationships) != 1 || len(one.Materials) != 1 {
		t.Fatalf("initial %+v %v", one, err)
	}
	one.Nodes[0].Meta["key"] = "tamper"
	verify, err := g.Select("root", "contains", 10)
	if err != nil || verify.Nodes[0].Meta["key"] != "original" {
		t.Fatalf("snapshot modified projector: %+v %v", verify, err)
	}
	bad := operation("op:2", 2, change(domain.ChangeAmendNode, map[string]interface{}{"node_id": "a", "title": "Updated"}), change(domain.ChangeCreateLink, map[string]interface{}{"link_id": "bad", "from_node_id": "root", "to_node_id": "absent", "type": "contains"}))
	if err := g.Apply(bad); err == nil {
		t.Fatal("invalid operation applied")
	}
	after, err := g.Select("root", "contains", 10)
	if err != nil || after.Position != 1 || after.Nodes[0].Title != "A" {
		t.Fatalf("partial operation visible: %+v %v", after, err)
	}
	second := operation("op:2", 2, change(domain.ChangeAmendNode, map[string]interface{}{"node_id": "a", "title": "Updated"}), change(domain.ChangeCreateLink, map[string]interface{}{"link_id": "rb", "from_node_id": "root", "to_node_id": "b", "type": "contains"}))
	if err := g.Apply(second); err != nil {
		t.Fatal(err)
	}
	if err := g.Apply(second); err != nil {
		t.Fatalf("duplicate: %v", err)
	}
	altered := second
	altered.ActorID = "other"
	if err := g.Apply(altered); err == nil {
		t.Fatal("conflicting replay accepted")
	}
	two, err := g.Select("root", "contains", 10)
	if err != nil || len(two.Nodes) != 3 || len(two.Relationships) != 2 || two.Nodes[0].Title != "Updated" {
		t.Fatalf("enter: %+v %v", two, err)
	}
	third := operation("op:3", 3, change(domain.ChangeRetireLink, map[string]interface{}{"link_id": "ra"}))
	if err := g.Apply(third); err != nil {
		t.Fatal(err)
	}
	three, err := g.Select("root", "contains", 10)
	if err != nil || len(three.Nodes) != 2 || len(three.Materials) != 0 {
		t.Fatalf("leave: %+v %v", three, err)
	}
	fourth := operation("op:4", 4, change(domain.ChangeRestoreLink, map[string]interface{}{"link_id": "ra"}))
	if err := g.Apply(fourth); err != nil {
		t.Fatal(err)
	}
	restored, err := g.Select("root", "contains", 10)
	if err != nil || len(restored.Nodes) != 3 || len(restored.Materials) != 1 {
		t.Fatalf("reenter: %+v %v", restored, err)
	}
	fifth := operation("op:5", 5, change(domain.ChangeRetireLink, map[string]interface{}{"link_id": "ra"}), change(domain.ChangeRetireMaterial, map[string]interface{}{"material_id": "m"}), change(domain.ChangeRetireNode, map[string]interface{}{"node_id": "a"}))
	if err := g.Apply(fifth); err != nil {
		t.Fatal(err)
	}
	retired, err := g.Select("root", "contains", 10)
	if err != nil || len(retired.Nodes) != 2 || len(retired.Relationships) != 1 || len(retired.Materials) != 0 {
		t.Fatalf("atomic retirement: %+v %v", retired, err)
	}
	if _, err := g.Select("root", "contains", 1); err == nil {
		t.Fatal("context bound ignored")
	}
	if err := g.Apply(operation("gap", 7)); err == nil {
		t.Fatal("gap accepted")
	}
}

func TestRecordSelectionUsesQualifiedEndpointsAndRetirement(t *testing.T) {
	g := New()
	ref := func(tenant, id string) map[string]interface{} {
		return map[string]interface{}{"tenant": tenant, "ledger": "organisation", "id": id}
	}
	row := func(id, tenant string) domain.Change {
		return change(domain.ChangeCreateNode, map[string]interface{}{"node_id": id, "title": id, "meta": map[string]interface{}{"resource_type": "contribution", "data": map[string]interface{}{"to": ref(tenant, "goal:one")}}})
	}
	if err := g.Apply(operation("one", 1, row("a", "tenant:a"), row("b", "tenant:a"), row("c", "tenant:b"))); err != nil {
		t.Fatal(err)
	}
	target := &QualifiedEndpoint{Tenant: "tenant:a", Ledger: "organisation", ID: "goal:one"}
	first, next, err := g.Records("contribution", "to", target, "", 1)
	if err != nil || len(first) != 1 || first[0].ID != "a" || next != "a" {
		t.Fatalf("first page: %v %q %v", first, next, err)
	}
	second, next, err := g.Records("contribution", "to", target, next, 1)
	if err != nil || len(second) != 1 || second[0].ID != "b" || next != "" {
		t.Fatalf("second page: %v %q %v", second, next, err)
	}
	first[0].Meta["resource_type"] = "tampered"
	if err := g.Apply(operation("two", 2, change(domain.ChangeRetireNode, map[string]interface{}{"node_id": "a"}))); err != nil {
		t.Fatal(err)
	}
	current, _, err := g.Records("contribution", "to", target, "", 10)
	if err != nil || len(current) != 1 || current[0].ID != "b" {
		t.Fatalf("retirement: %v %v", current, err)
	}
}

// Illustrative in-process selection costs, not an end-to-end sync benchmark.
func BenchmarkSelectGraph(b *testing.B) {
	for _, count := range []int{100, 1000} {
		b.Run(fmt.Sprintf("nodes-%d", count), func(b *testing.B) {
			g := New()
			changes := []domain.Change{change(domain.ChangeCreateNode, map[string]interface{}{"node_id": "root", "title": "Root"})}
			for i := 0; i < count; i++ {
				id := fmt.Sprintf("n:%d", i)
				changes = append(changes, change(domain.ChangeCreateNode, map[string]interface{}{"node_id": id, "title": "Node"}), change(domain.ChangeCreateLink, map[string]interface{}{"link_id": "l:" + id, "from_node_id": "root", "to_node_id": id, "type": "contains"}))
			}
			if err := g.Apply(operation("seed", 1, changes...)); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := g.Select("root", "contains", count+1); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Warm shallow navigation with one selected child among unrelated nodes.
// Index build and authoritative-store work are intentionally excluded.
func BenchmarkNavigateInterest(b *testing.B) {
	for _, count := range []int{100, 1000} {
		b.Run(fmt.Sprintf("unrelated-%d", count), func(b *testing.B) {
			g := New()
			changes := []domain.Change{change(domain.ChangeCreateNode, map[string]interface{}{"node_id": "root", "title": "Root"}), change(domain.ChangeCreateNode, map[string]interface{}{"node_id": "child", "title": "Child"}), change(domain.ChangeCreateLink, map[string]interface{}{"link_id": "edge", "from_node_id": "root", "to_node_id": "child", "type": "contains"})}
			for i := 0; i < count; i++ {
				changes = append(changes, change(domain.ChangeCreateNode, map[string]interface{}{"node_id": fmt.Sprintf("other:%d", i), "title": "Other"}))
			}
			if err := g.Apply(operation("seed", 1, changes...)); err != nil {
				b.Fatal(err)
			}
			if _, err := g.Navigate("root", "contains", 10); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := g.Navigate("root", "contains", 10); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
