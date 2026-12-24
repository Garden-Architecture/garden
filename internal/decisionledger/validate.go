// Package decisionledger contains bounded Decision-domain rules.
// The Kernel remains responsible for atomic application and history.
package decisionledger

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

// LedgerID is the independently identified Decision Ledger domain.
const LedgerID = "decision"

// ValidatorID is reserved for a new, independently bound Ledger. Registering
// this validator does not change any existing Ledger's identity or policy.
const ValidatorID = "garden.decision.graph.v1"

func text(v interface{}) bool {
	s, ok := v.(string)
	return ok && strings.TrimSpace(s) != ""
}

func object(v interface{}) map[string]interface{} {
	m, _ := v.(map[string]interface{})
	return m
}

func integer(v interface{}) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 9007199254740991 || math.Trunc(n) != n {
			return 0, false
		}
		return int64(n), true
	case int:
		if n < 0 {
			return 0, false
		}
		return int64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return n, true
	case json.Number:
		value, err := n.Int64()
		if err != nil || value < 0 || value > 9007199254740991 {
			return 0, false
		}
		return value, true
	default:
		return 0, false
	}
}

func stringList(v interface{}) bool {
	switch list := v.(type) {
	case []string:
		return true
	case []interface{}:
		for _, item := range list {
			if _, ok := item.(string); !ok {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func objectList(v interface{}) bool {
	switch list := v.(type) {
	case []interface{}:
		for _, item := range list {
			if object(item) == nil {
				return false
			}
		}
		return true
	case []map[string]interface{}:
		return true
	default:
		return false
	}
}

func structuredResourceType(kind string) bool {
	switch kind {
	case "proposal", "option", "plan", "recommendation", "resolution", "dissent", "evidence", "reversal":
		return true
	default:
		return false
	}
}

func governanceRecordKind(kind string) bool {
	switch kind {
	case "plan-approval", "observed-outcome", "decision-evidence-reference":
		return true
	default:
		return false
	}
}

// validateData mirrors the bounded Decision resource projection. Fields are
// checked when present so existing Decision records written before this
// validator remain supported; the observation boundary enforces the same types.
func validateData(kind string, data map[string]interface{}) error {
	if data == nil {
		return fmt.Errorf("Decision data unavailable")
	}
	if summary, present := data["summary"]; present && !text(summary) {
		return fmt.Errorf("Decision summary required")
	}
	for _, key := range []string{"title", "desiredChange"} {
		if value, present := data[key]; present && !text(value) {
			return fmt.Errorf("invalid Decision field %s", key)
		}
	}
	for _, key := range []string{"recommendedOption", "reason", "rationale", "authorityReport", "policyReport"} {
		if value, present := data[key]; present {
			if _, ok := value.(string); !ok {
				return fmt.Errorf("invalid Decision field %s", key)
			}
		}
	}
	for _, key := range []string{"proposalAddress", "planAddress", "resolutionAddress", "participantAddress", "implementationAddress", "supersedingResolutionAddress"} {
		if value, present := data[key]; present {
			if _, ok := value.(string); !ok {
				return fmt.Errorf("invalid Decision field %s", key)
			}
		}
	}
	for _, key := range []string{"options", "assumptions", "conditions"} {
		if value, present := data[key]; present && !stringList(value) {
			return fmt.Errorf("invalid Decision field %s", key)
		}
	}
	if value, present := data["provenance"]; present && object(value) == nil {
		return fmt.Errorf("invalid Decision provenance")
	}
	if value, present := data["planHash"]; present {
		if !text(value) {
			return fmt.Errorf("invalid Decision plan hash")
		}
	}
	if value, present := data["expiresAt"]; present {
		expiry, ok := value.(string)
		if !ok {
			return fmt.Errorf("invalid Decision expiry")
		}
		if _, err := time.Parse(time.RFC3339Nano, expiry); err != nil {
			return fmt.Errorf("invalid Decision expiry")
		}
	}
	if value, present := data["outcome"]; present {
		if !text(value) {
			return fmt.Errorf("invalid Decision outcome")
		}
	}
	if value, present := data["operations"]; present && !objectList(value) {
		return fmt.Errorf("invalid Decision operations")
	}
	switch kind {
	case "proposal", "option", "plan", "recommendation", "resolution", "dissent", "evidence", "reversal":
		return nil
	default:
		return fmt.Errorf("unsupported Decision node type")
	}
}

func validateGovernance(kind string, meta map[string]interface{}) error {
	switch kind {
	case "plan-approval":
		if meta["outcome"] != "approved" {
			return fmt.Errorf("invalid plan approval outcome")
		}
		for _, key := range []string{"plan_id", "plan_hash", "approver", "executor"} {
			if !text(meta[key]) {
				return fmt.Errorf("plan approval %s required", key)
			}
		}
		for _, key := range []string{"authority_version", "target_ledger", "approval_grant"} {
			if value, present := meta[key]; present {
				if _, ok := value.(string); !ok {
					return fmt.Errorf("invalid plan approval %s", key)
				}
			}
		}
		if value, present := meta["expires_at"]; present {
			expiry, ok := value.(string)
			if !ok {
				return fmt.Errorf("invalid plan approval expiry")
			}
			if _, err := time.Parse(time.RFC3339Nano, expiry); err != nil {
				return fmt.Errorf("invalid plan approval expiry")
			}
		}
		for _, key := range []string{"reason", "rationale"} {
			if value, present := meta[key]; present {
				if _, ok := value.(string); !ok {
					return fmt.Errorf("invalid plan approval %s", key)
				}
			}
		}
		if value, present := meta["conditions"]; present && !stringList(value) {
			return fmt.Errorf("invalid plan approval conditions")
		}
	case "observed-outcome":
		for _, key := range []string{"plan_id", "effect_operation"} {
			if !text(meta[key]) {
				return fmt.Errorf("observed outcome %s required", key)
			}
		}
		for _, key := range []string{"plan_hash", "target_ledger", "observed_by", "observation_authority", "approval_id"} {
			if value, present := meta[key]; present {
				if _, ok := value.(string); !ok {
					return fmt.Errorf("invalid observed outcome %s", key)
				}
			}
		}
		if value, present := meta["observed_type"]; present {
			observed, ok := value.(string)
			if !ok || (observed != "historical-node-state" && observed != "historical-link-state") {
				return fmt.Errorf("invalid observed outcome type")
			}
		}
	case "decision-evidence-reference":
		for _, key := range []string{"decision_id", "evidence_id", "evidence_version"} {
			if !text(meta[key]) {
				return fmt.Errorf("Decision evidence reference %s required", key)
			}
		}
		if meta["content_ledger"] != "content" {
			return fmt.Errorf("Decision evidence reference must target Content")
		}
		for _, key := range []string{"decision_position", "content_position"} {
			if _, ok := integer(meta[key]); !ok {
				return fmt.Errorf("invalid Decision evidence position")
			}
		}
		for _, key := range []string{"recorded_by", "observation_authority"} {
			if value, present := meta[key]; present {
				if _, ok := value.(string); !ok {
					return fmt.Errorf("invalid Decision evidence %s", key)
				}
			}
		}
	default:
		return fmt.Errorf("unsupported Decision record kind")
	}
	return nil
}

func decisionNodeKind(meta map[string]interface{}) (string, bool) {
	if meta == nil {
		return "", false
	}
	if ledger, present := meta["ledger_id"]; present {
		if ledger != LedgerID || meta["schema_version"] != "1.0.0" {
			return "", false
		}
		kind, _ := meta["resource_type"].(string)
		if !structuredResourceType(kind) {
			return "", false
		}
		return kind, true
	}
	kind, _ := meta["kind"].(string)
	if governanceRecordKind(kind) {
		return kind, true
	}
	return "", false
}

func validateNode(n domain.Node) (string, error) {
	if !text(n.ID) || !text(n.Title) {
		return "", fmt.Errorf("invalid Decision node identity")
	}
	kind, ok := decisionNodeKind(n.Meta)
	if !ok {
		return "", fmt.Errorf("unsupported Decision node")
	}
	if _, present := n.Meta["ledger_id"]; present {
		data := object(n.Meta["data"])
		if data == nil {
			return "", fmt.Errorf("Decision data unavailable")
		}
		if err := validateData(kind, data); err != nil {
			return "", err
		}
		return kind, nil
	}
	if err := validateGovernance(kind, n.Meta); err != nil {
		return "", err
	}
	return kind, nil
}

// Validator checks Decision-owned node and relationship invariants inside the
// Kernel writer transaction. It validates the complete resulting active graph
// and never consults another Ledger or grants authority.
func Validator(tenant string) func(context.Context, store.Tx, domain.Plan) error {
	return func(ctx context.Context, tx store.Tx, plan domain.Plan) error {
		if !text(tenant) {
			return fmt.Errorf("tenant is required")
		}
		if tx == nil {
			return fmt.Errorf("Decision Ledger transaction unavailable")
		}
		for _, c := range plan.Expanded {
			switch c.Kind {
			case domain.ChangeCreateNode, domain.ChangeAmendNode, domain.ChangeRetireNode,
				domain.ChangeCreateLink, domain.ChangeAmendLink, domain.ChangeRetireLink, domain.ChangeRestoreLink:
			default:
				return fmt.Errorf("unsupported Decision Ledger change %s", c.Kind)
			}
			if c.Kind == domain.ChangeAmendNode {
				if plan.AsOfSeq == nil {
					return fmt.Errorf("missing prior position")
				}
				id, _ := c.Payload["node_id"].(string)
				old, err := tx.GetNode(ctx, id, *plan.AsOfSeq)
				if err != nil || old == nil {
					return fmt.Errorf("prior Decision node unavailable")
				}
				oldKind, oldOK := decisionNodeKind(old.Meta)
				newKind, newOK := decisionNodeKind(object(c.Payload["meta"]))
				if !oldOK || !newOK || oldKind != newKind {
					return fmt.Errorf("Decision node type is immutable")
				}
			}
		}
		nodes, links, err := tx.ActiveGraph(ctx)
		if err != nil {
			return err
		}
		kinds := map[string]string{}
		for _, n := range nodes {
			kind, err := validateNode(n)
			if err != nil {
				return fmt.Errorf("%s: %w", n.ID, err)
			}
			kinds[n.ID] = kind
		}
		for _, l := range links {
			if !text(l.ID) || !text(l.FromNodeID) || !text(l.ToNodeID) || l.FromNodeID == l.ToNodeID {
				return fmt.Errorf("invalid Decision relationship identity")
			}
			switch l.Type {
			case "decides", "implements", "evidenced-by", "supersedes":
			default:
				return fmt.Errorf("unsupported Decision relationship")
			}
			// Decision relationships may reference independently authoritative
			// Product or Content identities without dereferencing them. The
			// Ledger owns only links touching at least one active Decision node.
			if _, ok := kinds[l.FromNodeID]; !ok {
				if _, ok = kinds[l.ToNodeID]; !ok {
					return fmt.Errorf("Decision relationship has no active Decision endpoint")
				}
			}
		}
		return nil
	}
}
