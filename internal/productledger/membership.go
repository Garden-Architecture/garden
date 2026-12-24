package productledger

import (
	"context"
	"errors"
	"fmt"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

// ErrProductMemberNotVisible deliberately does not distinguish a missing,
// retired or out-of-scope record at a disclosure boundary.
var ErrProductMemberNotVisible = errors.New("Product member not visible")

// ProductMembershipReader must read one Ledger at one consistent recorded
// position. A caller must separately establish the Ledger identity and ensure
// that the underlying read uses an appropriate transaction or snapshot.
type ProductMembershipReader interface {
	GetNode(context.Context, string, int64) (*domain.Node, error)
	GetLinksTo(context.Context, string, *string, *string, int64) ([]domain.Link, error)
}

// IsProductSubtreeMember establishes structural scope at a single recorded
// position. It confers no disclosure or traversal authority; a caller must
// separately resolve both before returning any data.
func IsProductSubtreeMember(ctx context.Context, reader ProductMembershipReader, productID, rootID, nodeID string, position int64) (bool, error) {
	for _, id := range []string{rootID, nodeID} {
		member, err := IsProductMember(ctx, reader, productID, id, position)
		if err != nil || !member {
			return false, err
		}
	}
	id := nodeID
	for depth := 0; depth < 4; depth++ {
		if id == rootID {
			return true, nil
		}
		if id == productID {
			return false, nil
		}
		typ := "contains"
		links, err := reader.GetLinksTo(ctx, id, nil, &typ, position)
		if err != nil || len(links) != 1 || links[0].Type != typ || links[0].ToNodeID != id || links[0].FromNodeID == "" {
			return false, fmt.Errorf("Product subtree lineage unavailable")
		}
		id = links[0].FromNodeID
	}
	return false, fmt.Errorf("Product subtree lineage invalid")
}

// IsProductMember checks only structural membership in a Product Tree. It is
// not disclosure authority: a trusted boundary must authenticate the actual
// participant, evaluate current applicable authority and purpose, enforce
// result-field and association restrictions, and avoid exposing this result to
// an unauthorised caller. External relationships do not confer membership.
// A false result means the observed valid hierarchy ends at another Product;
// absent, malformed or unavailable history is an error, not a negative proof.
func IsProductMember(ctx context.Context, reader ProductMembershipReader, productID, nodeID string, position int64) (bool, error) {
	if ctx == nil || reader == nil || productID == "" || nodeID == "" || position < 0 {
		return false, fmt.Errorf("Product membership unavailable")
	}
	root, err := reader.GetNode(ctx, productID, position)
	if err != nil || root == nil || root.ID != productID || root.Meta["ledger_id"] != "product" || root.Meta["resource_type"] != "product" {
		return false, fmt.Errorf("Product membership root unavailable")
	}
	id := nodeID
	visited := make(map[string]bool, 4)
	parentKind := map[string]string{"work-item": "job", "job": "goal", "goal": "product"}
	for depth := 0; depth < 4; depth++ {
		if visited[id] {
			return false, fmt.Errorf("Product membership hierarchy invalid")
		}
		visited[id] = true
		node, err := reader.GetNode(ctx, id, position)
		if errors.Is(err, store.ErrEntityNotVisible) {
			return false, ErrProductMemberNotVisible
		}
		if err != nil || node == nil || node.ID != id || node.Meta["ledger_id"] != "product" {
			return false, fmt.Errorf("Product membership node unavailable")
		}
		kind, _ := node.Meta["resource_type"].(string)
		if kind == "product" {
			return id == productID, nil
		}
		expected, ok := parentKind[kind]
		if !ok {
			return false, fmt.Errorf("Product membership hierarchy invalid")
		}
		contains := "contains"
		links, err := reader.GetLinksTo(ctx, id, nil, &contains, position)
		if err != nil || len(links) != 1 || links[0].Type != contains || links[0].ToNodeID != id || links[0].FromNodeID == "" {
			return false, fmt.Errorf("Product membership parent unavailable")
		}
		parent, err := reader.GetNode(ctx, links[0].FromNodeID, position)
		if err != nil || parent == nil || parent.ID != links[0].FromNodeID || parent.Meta["ledger_id"] != "product" || parent.Meta["resource_type"] != expected {
			return false, fmt.Errorf("Product membership hierarchy invalid")
		}
		id = parent.ID
	}
	return false, fmt.Errorf("Product membership hierarchy invalid")
}
