package decisionledger

import (
	"fmt"
	"strings"

	"garden.local/architecture/internal/domain"
)

// HistoryReference records an authority claim found in a historical Decision
// governance record. It does not establish that the claim was valid when the
// record was written; the caller must verify it against the authority Ledger.
type HistoryReference struct {
	Seq        int64
	NodeID     string
	Kind       string
	Actor      string
	Grant      string
	Subject    string
	Permission string
	Target     string
}

func decisionRelationship(kind string) bool {
	switch kind {
	case "decides", "implements", "evidenced-by", "supersedes":
		return true
	default:
		return false
	}
}

func historyReference(op domain.Operation, nodeID, kind string, meta map[string]interface{}) (HistoryReference, bool, error) {
	ref := HistoryReference{Seq: op.Seq, NodeID: nodeID, Kind: kind, Actor: op.ActorID}
	claim := func(field, subjectField, permission, targetField, target string) (bool, error) {
		raw, present := meta[field]
		if !present {
			return false, nil
		}
		grant, ok := raw.(string)
		if !ok || strings.TrimSpace(grant) == "" {
			return false, fmt.Errorf("Decision %s provenance unavailable", kind)
		}
		subject, _ := meta[subjectField].(string)
		if !text(subject) || subject != op.ActorID {
			return false, fmt.Errorf("Decision %s actor provenance unavailable", kind)
		}
		if targetField != "" {
			recorded, _ := meta[targetField].(string)
			if !text(recorded) {
				return false, fmt.Errorf("Decision %s target provenance unavailable", kind)
			}
			target = recorded
		}
		if !text(target) {
			return false, fmt.Errorf("Decision %s target provenance unavailable", kind)
		}
		ref.Grant, ref.Subject, ref.Permission, ref.Target = grant, subject, permission, target
		return true, nil
	}
	switch kind {
	case "plan-approval":
		ok, err := claim("approval_grant", "approver", "approve", "target_ledger", "")
		return ref, ok, err
	case "observed-outcome":
		ok, err := claim("observation_authority", "observed_by", "observe", "target_ledger", "")
		return ref, ok, err
	case "decision-evidence-reference":
		if meta["content_ledger"] != "content" {
			return ref, false, fmt.Errorf("Decision evidence target provenance unavailable")
		}
		ok, err := claim("observation_authority", "recorded_by", "observe", "", "content")
		return ref, ok, err
	default:
		return ref, false, nil
	}
}

// InspectHistory establishes that an unbound Ledger's authoritative operations
// are composed only of Decision-owned node and relationship changes and returns
// the authority claims that require independent verification. It does not apply
// the current Decision validator to historical records or assert that they were
// governed by it.
func InspectHistory(operations []domain.Operation) ([]HistoryReference, error) {
	if len(operations) == 0 {
		return nil, fmt.Errorf("Decision history unavailable")
	}
	references := []HistoryReference{}
	nodes := map[string]bool{}
	links := map[string]bool{}
	var lastSeq int64
	for _, op := range operations {
		if !text(op.ID) || op.Seq <= lastSeq || !text(op.ActorID) || len(op.Changes) == 0 {
			return nil, fmt.Errorf("invalid historical Decision operation")
		}
		lastSeq = op.Seq
		if op.ValidatorID != "" {
			return nil, fmt.Errorf("historical Decision operation has validator context")
		}
		for _, change := range op.Changes {
			switch change.Kind {
			case domain.ChangeCreateNode, domain.ChangeAmendNode:
				id, _ := change.Payload["node_id"].(string)
				title, _ := change.Payload["title"].(string)
				meta := object(change.Payload["meta"])
				if !text(id) || !text(title) || meta == nil {
					return nil, fmt.Errorf("invalid historical Decision node")
				}
				if change.Kind == domain.ChangeAmendNode && !nodes[id] {
					return nil, fmt.Errorf("historical Decision amendment has no prior node")
				}
				kind, ok := decisionNodeKind(meta)
				if !ok {
					return nil, fmt.Errorf("historical node is not Decision-owned")
				}
				if _, structured := meta["ledger_id"]; structured && object(meta["data"]) == nil {
					return nil, fmt.Errorf("historical Decision record unavailable")
				}
				nodes[id] = true
				if ref, ok, err := historyReference(op, id, kind, meta); err != nil {
					return nil, err
				} else if ok {
					references = append(references, ref)
				}
			case domain.ChangeCreateLink, domain.ChangeAmendLink:
				id, _ := change.Payload["link_id"].(string)
				from, _ := change.Payload["from_node_id"].(string)
				to, _ := change.Payload["to_node_id"].(string)
				kind, _ := change.Payload["type"].(string)
				if !text(id) || !text(from) || !text(to) || from == to || !decisionRelationship(kind) {
					return nil, fmt.Errorf("invalid historical Decision relationship")
				}
				if change.Kind == domain.ChangeAmendLink && !links[id] {
					return nil, fmt.Errorf("historical Decision relationship amendment has no prior link")
				}
				if !nodes[from] && !nodes[to] {
					return nil, fmt.Errorf("historical Decision relationship has no Decision provenance")
				}
				links[id] = true
			case domain.ChangeRetireNode:
				id, _ := change.Payload["node_id"].(string)
				if !text(id) || !nodes[id] {
					return nil, fmt.Errorf("historical Decision node retirement has no prior node")
				}
			case domain.ChangeRetireLink, domain.ChangeRestoreLink:
				id, _ := change.Payload["link_id"].(string)
				if !text(id) || !links[id] {
					return nil, fmt.Errorf("historical Decision relationship change has no prior link")
				}
			default:
				return nil, fmt.Errorf("unsupported historical Decision change")
			}
		}
	}
	return references, nil
}
