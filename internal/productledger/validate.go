// Package productledger implements Product-domain rules outside the Kernel.
package productledger

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"strings"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

const ValidatorID = "garden.product.graph.v1"

func text(v interface{}) bool                     { s, ok := v.(string); return ok && strings.TrimSpace(s) != "" }
func object(v interface{}) map[string]interface{} { m, _ := v.(map[string]interface{}); return m }

// validateData mirrors the bounded Product mutation schema. Domain rules
// remain here, outside generic Kernel mechanics.
func validateData(kind string, data map[string]interface{}) error {
	allowed := map[string]bool{"provenance": true, "snapshotMetadata": true, "snapshotOrder": true}
	switch kind {
	case "product":
		allowed["description"] = true
		allowed["purpose"] = true
		allowed["importSource"] = true
	case "goal":
		allowed["outcome"] = true
		allowed["description"] = true
	case "job":
		allowed["jobToBeDone"] = true
	case "work-item":
		allowed["description"] = true
		allowed["status"] = true
		allowed["acceptanceCriteria"] = true
	default:
		return fmt.Errorf("unsupported Product node type")
	}
	for key := range data {
		if !allowed[key] {
			return fmt.Errorf("unsupported Product field %s", key)
		}
	}
	for _, key := range []string{"provenance", "snapshotMetadata"} {
		if v, exists := data[key]; exists && object(v) == nil {
			return fmt.Errorf("invalid %s", key)
		}
	}
	if v, exists := data["snapshotOrder"]; exists {
		n, ok := v.(float64)
		if !ok || n < 0 || n > 9007199254740991 || math.Trunc(n) != n {
			return fmt.Errorf("invalid snapshot order")
		}
	}
	for _, key := range []string{"status", "description"} {
		if v, exists := data[key]; exists && !text(v) {
			return fmt.Errorf("invalid %s", key)
		}
	}
	if v, exists := data["acceptanceCriteria"]; exists {
		list, ok := v.([]interface{})
		if !ok {
			return fmt.Errorf("invalid acceptance criteria")
		}
		for _, item := range list {
			if !text(item) {
				return fmt.Errorf("invalid acceptance criterion")
			}
		}
	}
	if v, exists := data["importSource"]; exists {
		source := object(v)
		if source == nil || source["standardVersion"] != "0.1" {
			return fmt.Errorf("invalid import source")
		}
		for key := range source {
			if key != "standardVersion" && key != "snapshotAt" {
				return fmt.Errorf("invalid import source field")
			}
		}
		if value, exists := source["snapshotAt"]; exists {
			value, ok := value.(string)
			if !ok {
				return fmt.Errorf("invalid snapshot time")
			}
			if _, err := time.Parse(time.RFC3339Nano, value); err != nil {
				return fmt.Errorf("invalid snapshot time")
			}
		}
	}
	switch kind {
	case "product":
		if !text(data["description"]) || !text(data["purpose"]) {
			return fmt.Errorf("invalid Product semantics")
		}
	case "goal":
		if !text(data["outcome"]) {
			return fmt.Errorf("invalid Goal semantics")
		}
	case "job":
		jtbd := data["jobToBeDone"]
		if !text(jtbd) {
			parts := object(jtbd)
			if !text(parts["situation"]) || !text(parts["motivation"]) || !text(parts["expectedOutcome"]) {
				return fmt.Errorf("invalid Job semantics")
			}
			for key, value := range parts {
				if key != "actor" && key != "situation" && key != "motivation" && key != "expectedOutcome" {
					return fmt.Errorf("invalid Job field")
				}
				if !text(value) {
					return fmt.Errorf("invalid Job field")
				}
			}
		}
	case "work-item":
		if !text(data["description"]) {
			return fmt.Errorf("invalid Work Item semantics")
		}
	default:
		return fmt.Errorf("unsupported Product node type")
	}
	return nil
}

// ValidateEffect checks the complete resulting active graph. Its scope is
// structural validity only: approval and authority are enforced separately.
func ValidateEffect(ctx context.Context, tx store.Tx, plan domain.Plan) error {
	for _, c := range plan.Expanded {
		switch c.Kind {
		case domain.ChangeCreateNode, domain.ChangeAmendNode, domain.ChangeRetireNode,
			domain.ChangeCreateLink, domain.ChangeAmendLink, domain.ChangeRetireLink, domain.ChangeRestoreLink,
			domain.ChangeCreateMaterial, domain.ChangeAmendMaterial, domain.ChangeRetireMaterial, domain.ChangeRestoreMaterial:
		default:
			return fmt.Errorf("unsupported Product Ledger change %s", c.Kind)
		}
		if c.Kind == domain.ChangeAmendNode {
			id, _ := c.Payload["node_id"].(string)
			old, err := tx.GetNode(ctx, id, *plan.AsOfSeq)
			if err != nil {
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
	kinds := map[string]string{}
	for _, n := range nodes {
		kind, _ := n.Meta["resource_type"].(string)
		data := object(n.Meta["data"])
		if !text(n.Title) || n.Meta["ledger_id"] != "product" || n.Meta["schema_version"] != "1.0.0" || data == nil {
			return fmt.Errorf("invalid Product node %s", n.ID)
		}
		if err := validateData(kind, data); err != nil {
			return err
		}

		kinds[n.ID] = kind
	}
	parents := map[string]int{}
	for _, l := range links {
		from, fromOK := kinds[l.FromNodeID]
		to, toOK := kinds[l.ToNodeID]
		if !fromOK || !toOK {
			return fmt.Errorf("relationship endpoint is not active")
		}
		switch l.Type {
		case "contains":
			if !((from == "product" && to == "goal") || (from == "goal" && to == "job") || (from == "job" && to == "work-item")) {
				return fmt.Errorf("invalid Product hierarchy")
			}
			parents[l.ToNodeID]++
		case "depends-on", "supersedes":
			if from != "work-item" || to != "work-item" {
				return fmt.Errorf("invalid Work Item relationship")
			}
		default:
			return fmt.Errorf("unsupported Product relationship")
		}
	}
	materials, err := tx.ActiveMaterials(ctx)
	if err != nil {
		return err
	}
	for _, m := range materials {
		parsed, err := url.Parse(m.ContentRef)
		if _, exists := kinds[m.NodeID]; !exists || err != nil || !parsed.IsAbs() || ((parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host == "") || !text(m.Meta["title"]) {
			return fmt.Errorf("Material must reference an active Product node and have a URL and title")
		}
	}
	for id, kind := range kinds {
		if kind != "product" && parents[id] != 1 {
			return fmt.Errorf("non-root Product node must have exactly one parent")
		}
	}
	return nil
}
