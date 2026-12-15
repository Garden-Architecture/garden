// Package organisationledger contains bounded Organisation-domain rules.
// The Kernel remains responsible for atomic application and history.
package organisationledger

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

// ValidatorID is reserved for a new, independently bound Ledger. Registering
// this validator does not change any existing Ledger's identity or policy.
const ValidatorID = "garden.organisation.graph.v1"

func text(v interface{}) bool                     { s, ok := v.(string); return ok && strings.TrimSpace(s) != "" }
func object(v interface{}) map[string]interface{} { m, _ := v.(map[string]interface{}); return m }

// reference validates an opaque qualified identity. It makes no claim that
// the independently authoritative endpoint exists, is visible, or agrees.
func reference(v interface{}) bool {
	r := object(v)
	if len(r) != 3 || !text(r["tenant"]) || !text(r["ledger"]) || !text(r["id"]) {
		return false
	}
	return true
}

func validateData(kind string, data map[string]interface{}) error {
	allowed := map[string]bool{"provenance": true, "effectiveFrom": true, "effectiveUntil": true}
	switch kind {
	case "organisation":
		allowed["purpose"] = true
		if !text(data["purpose"]) {
			return fmt.Errorf("organisation purpose required")
		}
	case "organisation-goal":
		allowed["outcome"] = true
		allowed["description"] = true
		allowed["measures"] = true
		if !text(data["outcome"]) {
			return fmt.Errorf("goal outcome required")
		}
		if v, ok := data["description"]; ok && !text(v) {
			return fmt.Errorf("invalid goal description")
		}
		if v, ok := data["measures"]; ok {
			list, ok := v.([]interface{})
			if !ok {
				return fmt.Errorf("invalid measures")
			}
			for _, item := range list {
				if !text(item) {
					return fmt.Errorf("invalid measure")
				}
			}
		}
	case "relationship":
		for _, field := range []string{"type", "from", "to"} {
			allowed[field] = true
		}
		if !text(data["type"]) || !reference(data["from"]) || !reference(data["to"]) {
			return fmt.Errorf("invalid qualified relationship")
		}
		// This Ledger owns its assertions. Product contributions are distinct
		// Product-owned assertions and cannot be recorded under this domain.
		if data["type"] != "contributes-to" && data["type"] != "expects-product" {
			return fmt.Errorf("unsupported organisational assertion")
		}
		from, to := object(data["from"]), object(data["to"])
		if from["ledger"] != "organisation" {
			return fmt.Errorf("organisational assertion must originate in Organisation Ledger")
		}
		if data["type"] == "contributes-to" && to["ledger"] != "organisation" {
			return fmt.Errorf("goal contribution requires Organisation endpoint")
		}
		if data["type"] == "expects-product" && to["ledger"] != "product" {
			return fmt.Errorf("product expectation requires Product endpoint")
		}
	default:
		return fmt.Errorf("unsupported Organisation node type")
	}
	for key := range data {
		if !allowed[key] {
			return fmt.Errorf("unsupported Organisation field %s", key)
		}
	}
	if v, ok := data["provenance"]; ok && object(v) == nil {
		return fmt.Errorf("invalid provenance")
	}
	var start, end time.Time
	for _, field := range []string{"effectiveFrom", "effectiveUntil"} {
		if v, ok := data[field]; ok {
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
	return nil
}

// Validator binds local source identities to the configured tenant. This must
// only be used after the caller has verified the durable Ledger identity.
// It validates inside the Kernel writer transaction without consulting foreign
// authorities or implying that a target is valid or has consented.
func Validator(tenant string) func(context.Context, store.Tx, domain.Plan) error {
	return func(ctx context.Context, tx store.Tx, plan domain.Plan) error {
		if !text(tenant) {
			return fmt.Errorf("tenant is required")
		}
		return validateEffect(ctx, tx, plan, tenant)
	}
}

func validateEffect(ctx context.Context, tx store.Tx, plan domain.Plan, tenant string) error {
	for _, c := range plan.Expanded {
		switch c.Kind {
		case domain.ChangeCreateNode, domain.ChangeAmendNode, domain.ChangeRetireNode,
			domain.ChangeCreateMaterial, domain.ChangeAmendMaterial, domain.ChangeRetireMaterial, domain.ChangeRestoreMaterial:
		default:
			return fmt.Errorf("unsupported Organisation Ledger change %s", c.Kind)
		}
		if c.Kind == domain.ChangeAmendNode {
			if plan.AsOfSeq == nil {
				return fmt.Errorf("missing prior position")
			}
			id, _ := c.Payload["node_id"].(string)
			old, err := tx.GetNode(ctx, id, *plan.AsOfSeq)
			if err != nil || old == nil {
				return fmt.Errorf("prior node unavailable")
			}
			oldKind, oldOK := old.Meta["resource_type"].(string)
			newKind, newOK := object(c.Payload["meta"])["resource_type"].(string)
			if !oldOK || !newOK || oldKind != newKind {
				return fmt.Errorf("node type is immutable")
			}
		}
	}
	nodes, links, err := tx.ActiveGraph(ctx)
	if err != nil {
		return err
	}
	if len(links) != 0 {
		return fmt.Errorf("Organisation relationships must be independently identified records")
	}
	ids := map[string]bool{}
	kinds := map[string]string{}
	for _, n := range nodes {
		kind, _ := n.Meta["resource_type"].(string)
		ledger, _ := n.Meta["ledger_id"].(string)
		version, _ := n.Meta["schema_version"].(string)
		data := object(n.Meta["data"])
		if !text(n.Title) || ledger != "organisation" || version != "1.0.0" || data == nil {
			return fmt.Errorf("invalid Organisation node %s", n.ID)
		}
		if err := validateData(kind, data); err != nil {
			return fmt.Errorf("%s: %w", n.ID, err)
		}
		ids[n.ID] = true
		kinds[n.ID] = kind
	}
	for _, n := range nodes {
		if n.Meta["resource_type"] != "relationship" {
			continue
		}
		from := object(object(n.Meta["data"])["from"])
		id, _ := from["id"].(string)
		if from["tenant"] != tenant || kinds[id] != "organisation-goal" {
			return fmt.Errorf("organisation assertion source must be an active local goal")
		}
	}
	materials, err := tx.ActiveMaterials(ctx)
	if err != nil {
		return err
	}
	for _, m := range materials {
		u, err := url.Parse(m.ContentRef)
		if !ids[m.NodeID] || err != nil || !u.IsAbs() || ((u.Scheme == "http" || u.Scheme == "https") && u.Host == "") || !text(m.Meta["title"]) {
			return fmt.Errorf("invalid Organisation Material")
		}
	}
	return nil
}
