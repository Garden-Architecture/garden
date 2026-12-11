package productledger

import (
	"context"
	"fmt"
	"math"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

// VersionValidatorID selects the independently registered Product rules that
// add explicit version records. The original validator remains unchanged.
const LegacyVersionValidatorID = "garden.product.graph.v2"
const VersionValidatorID = "garden.product.graph.v2.1"

type baseGraph struct {
	store.Tx
	nodes []domain.Node
	links []domain.Link
}

func (g baseGraph) ActiveGraph(context.Context) ([]domain.Node, []domain.Link, error) {
	return g.nodes, g.links, nil
}

// ValidateVersionedEffect checks immutable Product and Product Tree Versions
// alongside all v1 Product invariants. A Tree Version references a recorded
// Ledger position rather than inventing a version for every ordinary change.
func ValidateVersionedEffect(ctx context.Context, tx store.Tx, plan domain.Plan) error {
	return validateVersionedEffect(ctx, tx, plan, true)
}

// ValidateLegacyVersionedEffect preserves the candidate v2 rules as first
// recorded; the later safe-number constraint has its own validator identity.
func ValidateLegacyVersionedEffect(ctx context.Context, tx store.Tx, plan domain.Plan) error {
	return validateVersionedEffect(ctx, tx, plan, false)
}

func validateVersionedEffect(ctx context.Context, tx store.Tx, plan domain.Plan, safePositions bool) error {
	if plan.AsOfSeq == nil {
		return fmt.Errorf("version basis unavailable")
	}
	nodes, links, err := tx.ActiveGraph(ctx)
	if err != nil {
		return err
	}
	kinds := map[string]string{}
	versions := map[string]domain.Node{}
	baseNodes := make([]domain.Node, 0, len(nodes))
	baseLinks := make([]domain.Link, 0, len(links))
	for _, n := range nodes {
		kind, _ := n.Meta["resource_type"].(string)
		kinds[n.ID] = kind
		if kind == "product-version" || kind == "product-tree-version" {
			versions[n.ID] = n
		} else {
			baseNodes = append(baseNodes, n)
		}
	}
	parents := map[string]int{}
	versionProduct := map[string]string{}
	for _, l := range links {
		if l.Type == "has-version" {
			kind := kinds[l.ToNodeID]
			if kinds[l.FromNodeID] != "product" || (kind != "product-version" && kind != "product-tree-version") {
				return fmt.Errorf("invalid Product version relationship")
			}
			parents[l.ToNodeID]++
			versionProduct[l.ToNodeID] = l.FromNodeID
		} else {
			baseLinks = append(baseLinks, l)
		}
	}
	for id, n := range versions {
		d := object(n.Meta["data"])
		if n.Meta["ledger_id"] != "product" || n.Meta["schema_version"] != "1.0.0" || !text(n.Title) || d == nil || !text(d["description"]) || parents[id] != 1 {
			return fmt.Errorf("invalid Product version")
		}
		for k := range d {
			if k != "description" && k != "basisPosition" && k != "provenance" {
				return fmt.Errorf("unsupported Product version field")
			}
		}
		if v, ok := d["provenance"]; ok && object(v) == nil {
			return fmt.Errorf("invalid version provenance")
		}
		if kinds[id] == "product-tree-version" {
			v, ok := d["basisPosition"].(float64)
			if !ok || v < 0 || (safePositions && v > 9007199254740991) || v > float64(*plan.AsOfSeq) || math.Trunc(v) != v {
				return fmt.Errorf("invalid Product Tree Version basis")
			}
			root, e := tx.GetNode(ctx, versionProduct[id], int64(v))
			if e != nil || root.Meta["resource_type"] != "product" {
				return fmt.Errorf("Product unavailable at version basis")
			}
		} else if _, ok := d["basisPosition"]; ok {
			return fmt.Errorf("Product Version has no tree basis")
		}
	}
	basePlan := plan
	basePlan.Expanded = nil
	for _, c := range plan.Expanded {
		switch c.Kind {
		case domain.ChangeCreateNode:
			kind, _ := object(c.Payload["meta"])["resource_type"].(string)
			if kind == "product-version" || kind == "product-tree-version" {
				continue
			}
		case domain.ChangeCreateLink:
			if c.Payload["type"] == "has-version" {
				continue
			}
		case domain.ChangeAmendNode, domain.ChangeRetireNode:
			id, _ := c.Payload["node_id"].(string)
			old, e := tx.GetNode(ctx, id, *plan.AsOfSeq)
			if e != nil {
				return e
			}
			kind, _ := old.Meta["resource_type"].(string)
			if kind == "product-version" || kind == "product-tree-version" {
				return fmt.Errorf("Product versions are immutable")
			}
		case domain.ChangeAmendLink, domain.ChangeRetireLink, domain.ChangeRestoreLink:
			id, _ := c.Payload["link_id"].(string)
			old, e := tx.GetLink(ctx, id, *plan.AsOfSeq)
			if e == nil && old.Type == "has-version" {
				return fmt.Errorf("Product version relationships are immutable")
			}
		}
		basePlan.Expanded = append(basePlan.Expanded, c)
	}
	return ValidateEffect(ctx, baseGraph{Tx: tx, nodes: baseNodes, links: baseLinks}, basePlan)
}

// SelectedVersionValidatorID adds explicit recorded Version selection without
// changing either earlier versioned validator's meaning. Selection is not a
// claim about effective time.
const SelectedVersionValidatorID = "garden.product.graph.v3"

type selectionGraph struct {
	store.Tx
	nodes []domain.Node
	links []domain.Link
}

func (g selectionGraph) ActiveGraph(context.Context) ([]domain.Node, []domain.Link, error) {
	return g.nodes, g.links, nil
}

func isSelection(kind string) bool {
	return kind == "selected-product-version" || kind == "selected-tree-version"
}

// ValidateSelectedVersionEffect verifies that each Product has at most one
// recorded selection of each kind, pointing to one of its own Versions.
func ValidateSelectedVersionEffect(ctx context.Context, tx store.Tx, plan domain.Plan) error {
	if plan.AsOfSeq == nil {
		return fmt.Errorf("selection basis unavailable")
	}
	nodes, links, err := tx.ActiveGraph(ctx)
	if err != nil {
		return err
	}
	kinds := map[string]string{}
	for _, n := range nodes {
		kinds[n.ID], _ = n.Meta["resource_type"].(string)
	}
	ownership := map[string]map[string]bool{}
	for _, l := range links {
		if l.Type == "has-version" {
			if ownership[l.FromNodeID] == nil {
				ownership[l.FromNodeID] = map[string]bool{}
			}
			ownership[l.FromNodeID][l.ToNodeID] = true
		}
	}
	selections := map[string]bool{}
	baseLinks := make([]domain.Link, 0, len(links))
	for _, l := range links {
		if !isSelection(l.Type) {
			baseLinks = append(baseLinks, l)
			continue
		}
		expected := "product-version"
		if l.Type == "selected-tree-version" {
			expected = "product-tree-version"
		}
		key := l.FromNodeID + "\x00" + l.Type
		if kinds[l.FromNodeID] != "product" || kinds[l.ToNodeID] != expected || !ownership[l.FromNodeID][l.ToNodeID] || selections[key] {
			return fmt.Errorf("invalid recorded Version selection")
		}
		selections[key] = true
	}
	base := plan
	base.Expanded = nil
	for _, change := range plan.Expanded {
		skip := false
		switch change.Kind {
		case domain.ChangeCreateLink:
			kind, _ := change.Payload["type"].(string)
			skip = isSelection(kind)
		case domain.ChangeAmendLink, domain.ChangeRetireLink, domain.ChangeRestoreLink:
			id, _ := change.Payload["link_id"].(string)
			old, e := tx.GetLink(ctx, id, *plan.AsOfSeq)
			kind, _ := change.Payload["type"].(string)
			skip = (e == nil && isSelection(old.Type) && (change.Kind != domain.ChangeAmendLink || isSelection(kind)))
		}
		if !skip {
			base.Expanded = append(base.Expanded, change)
		}
	}
	return ValidateVersionedEffect(ctx, selectionGraph{Tx: tx, nodes: nodes, links: baseLinks}, base)
}
