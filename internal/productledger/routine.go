package productledger

import (
	"context"
	"crypto/sha256"
	"fmt"
	"reflect"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

// RoutineScope describes explicit scope and a fixed domain policy version.
// Evaluating a scope does not itself grant execution authority.
type DescriptionEdit struct{ WorkID, FromSHA256, ToSHA256 string }
type RoutineScope struct {
	ProductID         string
	JobIDs            []string
	AllowedIncrements []string
	DescriptionEdits  []DescriptionEdit
	PolicyVersion     string
}

const RoutinePolicyVersion = "garden.product.routine.v1"

func mapValue(v interface{}) map[string]interface{} { m, _ := v.(map[string]interface{}); return m }
func copyMap(m map[string]interface{}) map[string]interface{} {
	c := make(map[string]interface{}, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}
func status(data map[string]interface{}) (string, error) {
	direct, _ := data["status"].(string)
	metadata := mapValue(data["snapshotMetadata"])
	nested, _ := metadata["status"].(string)
	if direct != "" && nested != "" && direct != nested {
		return "", fmt.Errorf("conflicting status")
	}
	if nested != "" {
		return nested, nil
	}
	return direct, nil
}
func stripRoutineFields(meta map[string]interface{}) map[string]interface{} {
	m := copyMap(meta)
	data := copyMap(mapValue(m["data"]))
	delete(data, "status")
	delete(data, "description")
	if v, ok := data["snapshotMetadata"]; ok {
		saved := copyMap(mapValue(v))
		delete(saved, "status")
		delete(saved, "progress")
		data["snapshotMetadata"] = saved
	}
	m["data"] = data
	return m
}
func checkStatus(v string) bool {
	return v == "" || v == "planned" || v == "in-progress" || v == "blocked" || v == "complete"
}

// CheckRoutineEffects uses prior authoritative history and the exact expanded
// changes. Every change must fit one scope; unrecognised effects fail closed.
func CheckRoutineEffects(ctx context.Context, tx store.Tx, plan domain.Plan, scope RoutineScope) error {
	if tx == nil || plan.AsOfSeq == nil || scope.ProductID == "" || scope.PolicyVersion != RoutinePolicyVersion || len(scope.JobIDs) == 0 || len(scope.AllowedIncrements) == 0 || len(plan.Expanded) == 0 {
		return fmt.Errorf("routine scope unavailable")
	}
	pos := *plan.AsOfSeq
	jobs := make(map[string]bool, len(scope.JobIDs))
	for _, id := range scope.JobIDs {
		if id == "" || jobs[id] {
			return fmt.Errorf("invalid Job scope")
		}
		jobs[id] = true
		job, err := tx.GetNode(ctx, id, pos)
		if err != nil || job.Meta["resource_type"] != "job" {
			return fmt.Errorf("scoped Job unavailable")
		}
		parents, err := tx.GetLinksTo(ctx, id, nil, nil, pos)
		if err != nil {
			return err
		}
		if len(parents) != 1 || parents[0].Type != "contains" {
			return fmt.Errorf("Job hierarchy unavailable")
		}
		goal, err := tx.GetNode(ctx, parents[0].FromNodeID, pos)
		if err != nil || goal.Meta["resource_type"] != "goal" {
			return fmt.Errorf("Goal unavailable")
		}
		roots, err := tx.GetLinksTo(ctx, goal.ID, nil, nil, pos)
		if err != nil {
			return err
		}
		if len(roots) != 1 || roots[0].Type != "contains" || roots[0].FromNodeID != scope.ProductID {
			return fmt.Errorf("Product scope mismatch")
		}
		root, err := tx.GetNode(ctx, scope.ProductID, pos)
		if err != nil || root.Meta["resource_type"] != "product" {
			return fmt.Errorf("Product unavailable")
		}
	}
	allowedIncrement := func(data map[string]interface{}) bool {
		increment, ok := mapValue(data["snapshotMetadata"])["increment"].(string)
		if !ok || increment == "" {
			return false
		}
		for _, permitted := range scope.AllowedIncrements {
			if increment == permitted {
				return true
			}
		}
		return false
	}
	created := map[string]bool{}
	attached := map[string]bool{}
	complete := map[string]bool{}
	evidence := map[string]bool{}
	inScope := func(id string) bool {
		if created[id] {
			return true
		}
		n, err := tx.GetNode(ctx, id, pos)
		if err != nil || n.Meta["resource_type"] != "work-item" || !allowedIncrement(mapValue(n.Meta["data"])) {
			return false
		}
		parents, err := tx.GetLinksTo(ctx, id, nil, nil, pos)
		if err != nil {
			return false
		}
		count := 0
		for _, link := range parents {
			if link.Type == "contains" && jobs[link.FromNodeID] {
				count++
			} else if link.Type == "contains" {
				return false
			}
		}
		return count == 1
	}
	// Discover all created identities before validating links or evidence.
	for _, c := range plan.Expanded {
		if c.Kind == domain.ChangeCreateNode {
			id, _ := c.Payload["node_id"].(string)
			m := mapValue(c.Payload["meta"])
			d := mapValue(m["data"])
			if id == "" || created[id] || m["ledger_id"] != "product" || m["resource_type"] != "work-item" || d == nil || !allowedIncrement(d) {
				return fmt.Errorf("routine creation denied")
			}
			state, err := status(d)
			if err != nil || (state != "" && state != "planned") {
				return fmt.Errorf("new Work Item must be planned")
			}
			created[id] = true
		}
	}
	for _, c := range plan.Expanded {
		switch c.Kind {
		case domain.ChangeCreateNode:
		case domain.ChangeCreateLink:
			from, _ := c.Payload["from_node_id"].(string)
			to, _ := c.Payload["to_node_id"].(string)
			if c.Payload["type"] != "contains" || !jobs[from] || !created[to] || attached[to] {
				return fmt.Errorf("routine relationship denied")
			}
			attached[to] = true
		case domain.ChangeAmendNode:
			id, _ := c.Payload["node_id"].(string)
			if created[id] || !inScope(id) {
				return fmt.Errorf("Work Item outside routine scope")
			}
			old, err := tx.GetNode(ctx, id, pos)
			if err != nil {
				return err
			}
			updated := mapValue(c.Payload["meta"])
			oldDescription, oldOK := mapValue(old.Meta["data"])["description"].(string)
			newDescription, newOK := mapValue(updated["data"])["description"].(string)
			if !oldOK || !newOK {
				return fmt.Errorf("description unavailable")
			}
			if oldDescription != newDescription {
				oldHash := fmt.Sprintf("%x", sha256.Sum256([]byte(oldDescription)))
				newHash := fmt.Sprintf("%x", sha256.Sum256([]byte(newDescription)))
				matched := false
				for _, edit := range scope.DescriptionEdits {
					if edit.WorkID == id && edit.FromSHA256 == oldHash && edit.ToSHA256 == newHash {
						matched = true
					}
				}
				if !matched {
					return fmt.Errorf("description amendment requires review")
				}
			}
			if c.Payload["title"] != old.Title || updated == nil || !reflect.DeepEqual(stripRoutineFields(old.Meta), stripRoutineFields(updated)) {
				return fmt.Errorf("protected Product fields changed")
			}
			data := mapValue(updated["data"])
			if data == nil {
				return fmt.Errorf("invalid Work Item data")
			}
			state, err := status(data)
			if err != nil || !checkStatus(state) {
				return fmt.Errorf("invalid routine status")
			}
			previous, err := status(mapValue(old.Meta["data"]))
			if err != nil {
				return err
			}
			if state == "complete" && previous != "complete" {
				complete[id] = true
			}
		case domain.ChangeCreateMaterial:
			id, _ := c.Payload["node_id"].(string)
			m := mapValue(c.Payload["meta"])
			if !inScope(id) || m["relationship"] != "evidence" || !text(m["title"]) || !text(c.Payload["content_ref"]) {
				return fmt.Errorf("routine evidence denied")
			}
			evidence[id] = true
		default:
			return fmt.Errorf("routine effect requires approval")
		}
	}
	for id := range created {
		if !attached[id] {
			return fmt.Errorf("new Work Item has no scoped parent")
		}
	}
	for id := range complete {
		if !evidence[id] {
			return fmt.Errorf("completion requires associated evidence")
		}
	}
	return nil
}
