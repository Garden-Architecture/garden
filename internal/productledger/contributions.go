package productledger

import (
	"context"
	"fmt"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

// ContributionValidatorID identifies new rules; existing Ledger bindings and
// earlier validators retain their original semantics until explicitly changed.
const ContributionValidatorID = "garden.product.graph.v4"

// ContributionValidator validates Product-owned assertions with qualified
// Organisation targets. It does not infer the target exists or has consented.
func ContributionValidator(tenant string) func(context.Context, store.Tx, domain.Plan) error {
	return func(ctx context.Context, tx store.Tx, plan domain.Plan) error {
		if !text(tenant) || plan.AsOfSeq == nil {
			return fmt.Errorf("contribution basis unavailable")
		}
		nodes, links, err := tx.ActiveGraph(ctx)
		if err != nil {
			return err
		}
		kinds := map[string]string{}
		base := make([]domain.Node, 0, len(nodes))
		for _, n := range nodes {
			kind, _ := n.Meta["resource_type"].(string)
			kinds[n.ID] = kind
			if kind != "product-contribution" {
				base = append(base, n)
			}
		}
		for _, n := range nodes {
			if kinds[n.ID] != "product-contribution" {
				continue
			}
			ledger, _ := n.Meta["ledger_id"].(string)
			version, _ := n.Meta["schema_version"].(string)
			d := object(n.Meta["data"])
			relationType, _ := d["type"].(string)
			if ledger != "product" || version != "1.0.0" || !text(n.Title) || d == nil || relationType != "contributes-to" {
				return fmt.Errorf("invalid Product contribution")
			}
			for key := range d {
				if key != "type" && key != "from" && key != "to" && key != "provenance" && key != "effectiveFrom" && key != "effectiveUntil" {
					return fmt.Errorf("unsupported contribution field")
				}
			}
			from, to := object(d["from"]), object(d["to"])
			qualified := func(r map[string]interface{}) bool {
				return len(r) == 3 && text(r["tenant"]) && text(r["ledger"]) && text(r["id"])
			}
			if !qualified(from) || !qualified(to) {
				return fmt.Errorf("unqualified endpoint")
			}
			fromTenant, _ := from["tenant"].(string)
			fromLedger, _ := from["ledger"].(string)
			fromID, _ := from["id"].(string)
			toLedger, _ := to["ledger"].(string)
			if fromTenant != tenant || fromLedger != "product" || kinds[fromID] != "product" || toLedger != "organisation" {
				return fmt.Errorf("invalid contribution authority")
			}
			if p, ok := d["provenance"]; ok && object(p) == nil {
				return fmt.Errorf("invalid provenance")
			}
			var start, end time.Time
			for _, field := range []string{"effectiveFrom", "effectiveUntil"} {
				if v, ok := d[field]; ok {
					s, ok := v.(string)
					if !ok {
						return fmt.Errorf("invalid effective time")
					}
					parsed, err := time.Parse(time.RFC3339Nano, s)
					if err != nil {
						return fmt.Errorf("invalid effective time")
					}
					if field == "effectiveFrom" {
						start = parsed
					} else {
						end = parsed
					}
				}
			}
			if !start.IsZero() && !end.IsZero() && !start.Before(end) {
				return fmt.Errorf("invalid effective interval")
			}
		}
		filtered := plan
		filtered.Expanded = nil
		for _, c := range plan.Expanded {
			skip := false
			switch c.Kind {
			case domain.ChangeCreateNode:
				kind, _ := object(c.Payload["meta"])["resource_type"].(string)
				skip = kind == "product-contribution"
			case domain.ChangeAmendNode, domain.ChangeRetireNode:
				id, _ := c.Payload["node_id"].(string)
				old, err := tx.GetNode(ctx, id, *plan.AsOfSeq)
				if err != nil {
					return err
				}
				oldKind, _ := old.Meta["resource_type"].(string)
				if oldKind == "product-contribution" {
					skip = true
					if c.Kind == domain.ChangeAmendNode {
						newKind, _ := object(c.Payload["meta"])["resource_type"].(string)
						if newKind != oldKind {
							return fmt.Errorf("node type is immutable")
						}
					}
				}
			}
			if !skip {
				filtered.Expanded = append(filtered.Expanded, c)
			}
		}
		return ValidateSelectedVersionEffect(ctx, selectionGraph{Tx: tx, nodes: base, links: links}, filtered)
	}
}
