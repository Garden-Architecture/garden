package api

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/store"
)

const decisionObservationLimit = 100

var decisionObservationReferenceTypes = []string{"decides", "implements", "evidenced-by", "supersedes"}

func decisionObservationResourceType(kind string) bool {
	switch kind {
	case "proposal", "option", "plan", "recommendation", "resolution", "dissent", "evidence", "reversal":
		return true
	default:
		return false
	}
}

// DecisionObservation discloses exactly one authorised Decision-owned record,
// its direct Decision relationships and its Decision evidence references. It
// does not dereference Material or Content records and does not grant Product,
// Organisation or Ledger-wide observation authority.
type DecisionObservation struct {
	Verifier               auth.RequestAuthenticator
	People, Decision       *store.PostgresStore
	Tenant                 string
	Now                    func() time.Time
	CheckCredential        func(context.Context, auth.Principal, time.Time) error
	CheckConnection        func(context.Context, auth.Principal, string, string, time.Time) error
	CheckDecisionAuthority func(context.Context, *store.PostgresStore, string) error
}

type decisionObservationRecord struct {
	ID         string                 `json:"id"`
	Name       string                 `json:"name"`
	Type       string                 `json:"type"`
	Attributes map[string]interface{} `json:"attributes"`
}

type decisionObservationRelationship struct {
	LinkID     string `json:"link_id"`
	Type       string `json:"type"`
	FromNodeID string `json:"from_node_id"`
	ToNodeID   string `json:"to_node_id"`
	Direction  string `json:"direction"`
}

type decisionObservationEvidence struct {
	ID               string `json:"id"`
	Title            string `json:"title"`
	DecisionID       string `json:"decision_id"`
	DecisionPosition int64  `json:"decision_position"`
	ContentLedger    string `json:"content_ledger"`
	EvidenceID       string `json:"evidence_id"`
	EvidenceVersion  string `json:"evidence_version"`
	ContentPosition  int64  `json:"content_position"`
	RecordedBy       string `json:"recorded_by,omitempty"`
}

type decisionObservationResponse struct {
	Tenant        string                            `json:"tenant"`
	Ledger        string                            `json:"ledger"`
	Participant   string                            `json:"participant"`
	Position      int64                             `json:"position"`
	Decision      decisionObservationRecord         `json:"decision"`
	Relationships []decisionObservationRelationship `json:"relationships"`
	Evidence      []decisionObservationEvidence     `json:"evidence"`
	Complete      bool                              `json:"complete"`
	Disclosure    *observationDisclosure            `json:"disclosure,omitempty"`
}

func decisionObservationString(attributes, source map[string]interface{}, sourceKey, targetKey string) error {
	raw, present := source[sourceKey]
	if !present || raw == nil {
		return nil
	}
	value, ok := raw.(string)
	if !ok {
		return errors.New("invalid Decision attribute")
	}
	if strings.TrimSpace(value) != "" {
		attributes[targetKey] = value
	}
	return nil
}

func decisionObservationStrings(attributes, source map[string]interface{}, key string) error {
	raw, present := source[key]
	if !present || raw == nil {
		return nil
	}
	values := make([]string, 0)
	switch typed := raw.(type) {
	case []string:
		values = append(values, typed...)
	case []interface{}:
		for _, item := range typed {
			value, ok := item.(string)
			if !ok {
				return errors.New("invalid Decision attribute")
			}
			values = append(values, value)
		}
	default:
		return errors.New("invalid Decision attribute")
	}
	attributes[key] = values
	return nil
}

func decisionObservationRationale(attributes, source map[string]interface{}) error {
	if _, present := source["rationale"]; present {
		return decisionObservationString(attributes, source, "rationale", "rationale")
	}
	return decisionObservationString(attributes, source, "reason", "rationale")
}

func addDecisionDataAttributes(attributes, data map[string]interface{}) error {
	for _, key := range []string{"summary", "outcome", "desiredChange", "recommendedOption", "planHash"} {
		if err := decisionObservationString(attributes, data, key, key); err != nil {
			return err
		}
	}
	for _, key := range []string{"conditions", "assumptions"} {
		if err := decisionObservationStrings(attributes, data, key); err != nil {
			return err
		}
	}
	return decisionObservationRationale(attributes, data)
}

func addDecisionGovernanceAttributes(attributes, meta map[string]interface{}) error {
	for _, key := range []string{"outcome", "plan_id", "plan_hash", "target_ledger", "expires_at", "observed_type", "approver", "executor", "observed_by"} {
		if err := decisionObservationString(attributes, meta, key, key); err != nil {
			return err
		}
	}
	if err := decisionObservationStrings(attributes, meta, "conditions"); err != nil {
		return err
	}
	return decisionObservationRationale(attributes, meta)
}

func projectDecisionRecord(n *domain.Node) (decisionObservationRecord, error) {
	if n == nil || n.ID == "" || strings.TrimSpace(n.Title) == "" {
		return decisionObservationRecord{}, governance.ErrDecisionObservationDenied
	}
	record := decisionObservationRecord{ID: n.ID, Name: n.Title, Attributes: map[string]interface{}{}}
	if rawLedger, present := n.Meta["ledger_id"]; present {
		if rawLedger != "decision" {
			return decisionObservationRecord{}, governance.ErrDecisionObservationDenied
		}
		kind, _ := n.Meta["resource_type"].(string)
		if !decisionObservationResourceType(kind) || n.Meta["schema_version"] != "1.0.0" {
			return decisionObservationRecord{}, governance.ErrDecisionObservationDenied
		}
		data, ok := n.Meta["data"].(map[string]interface{})
		if !ok {
			return decisionObservationRecord{}, errors.New("Decision data unavailable")
		}
		if err := addDecisionDataAttributes(record.Attributes, data); err != nil {
			return decisionObservationRecord{}, err
		}
		record.Type = kind
		return record, nil
	}
	kind, _ := n.Meta["kind"].(string)
	if kind != "plan-approval" && kind != "observed-outcome" {
		return decisionObservationRecord{}, governance.ErrDecisionObservationDenied
	}
	if err := addDecisionGovernanceAttributes(record.Attributes, n.Meta); err != nil {
		return decisionObservationRecord{}, err
	}
	record.Type = kind
	return record, nil
}

func decisionObservationPosition(value interface{}) (int64, bool) {
	switch typed := value.(type) {
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) || typed < 0 || typed > 9007199254740991 || math.Trunc(typed) != typed {
			return 0, false
		}
		return int64(typed), true
	case int:
		if typed < 0 {
			return 0, false
		}
		return int64(typed), true
	case int64:
		if typed < 0 {
			return 0, false
		}
		return typed, true
	case json.Number:
		position, err := typed.Int64()
		if err != nil || position < 0 || position > 9007199254740991 {
			return 0, false
		}
		return position, true
	default:
		return 0, false
	}
}

func projectDecisionEvidence(n *domain.Node, decisionID string) (decisionObservationEvidence, error) {
	if n == nil || n.ID == "" || strings.TrimSpace(n.Title) == "" || fieldText(n.Meta, "kind") != "decision-evidence-reference" || fieldText(n.Meta, "decision_id") != decisionID {
		return decisionObservationEvidence{}, errors.New("Decision evidence reference unavailable")
	}
	contentLedger := fieldText(n.Meta, "content_ledger")
	evidenceID := fieldText(n.Meta, "evidence_id")
	evidenceVersion := fieldText(n.Meta, "evidence_version")
	decisionPosition, decisionOK := decisionObservationPosition(n.Meta["decision_position"])
	contentPosition, contentOK := decisionObservationPosition(n.Meta["content_position"])
	if contentLedger != "content" || evidenceID == "" || evidenceVersion == "" || !decisionOK || !contentOK {
		return decisionObservationEvidence{}, errors.New("Decision evidence reference unavailable")
	}
	recordedBy := ""
	if raw, present := n.Meta["recorded_by"]; present && raw != nil {
		value, ok := raw.(string)
		if !ok {
			return decisionObservationEvidence{}, errors.New("Decision evidence reference unavailable")
		}
		recordedBy = value
	}
	return decisionObservationEvidence{ID: n.ID, Title: n.Title, DecisionID: decisionID, DecisionPosition: decisionPosition, ContentLedger: contentLedger, EvidenceID: evidenceID, EvidenceVersion: evidenceVersion, ContentPosition: contentPosition, RecordedBy: recordedBy}, nil
}

func fieldText(meta map[string]interface{}, key string) string {
	value, _ := meta[key].(string)
	return value
}

func readDecisionRelationships(ctx context.Context, tx store.Tx, decisionID string, position int64) ([]decisionObservationRelationship, bool, error) {
	seen := map[string]bool{}
	result := make([]decisionObservationRelationship, 0)
	for _, kind := range decisionObservationReferenceTypes {
		linkType := kind
		outgoing, err := tx.GetLinksFrom(ctx, decisionID, nil, &linkType, position)
		if err != nil {
			return nil, false, err
		}
		incoming, err := tx.GetLinksTo(ctx, decisionID, nil, &linkType, position)
		if err != nil {
			return nil, false, err
		}
		for _, group := range [][]domain.Link{outgoing, incoming} {
			for _, link := range group {
				if link.ID == "" || link.Type != kind || link.FromNodeID == "" || link.ToNodeID == "" || (link.FromNodeID != decisionID && link.ToNodeID != decisionID) {
					return nil, false, errors.New("invalid Decision relationship")
				}
				if seen[link.ID] {
					continue
				}
				seen[link.ID] = true
				direction := "outgoing"
				if link.FromNodeID != decisionID {
					direction = "incoming"
				}
				result = append(result, decisionObservationRelationship{LinkID: link.ID, Type: link.Type, FromNodeID: link.FromNodeID, ToNodeID: link.ToNodeID, Direction: direction})
			}
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Type != result[j].Type {
			return result[i].Type < result[j].Type
		}
		if result[i].Direction != result[j].Direction {
			return result[i].Direction < result[j].Direction
		}
		if result[i].FromNodeID != result[j].FromNodeID {
			return result[i].FromNodeID < result[j].FromNodeID
		}
		if result[i].ToNodeID != result[j].ToNodeID {
			return result[i].ToNodeID < result[j].ToNodeID
		}
		return result[i].LinkID < result[j].LinkID
	})
	complete := true
	if len(result) > decisionObservationLimit {
		result = result[:decisionObservationLimit]
		complete = false
	}
	return result, complete, nil
}

func decisionEvidenceNodeIDs(ctx context.Context, decisions *store.PostgresStore, decisionID string, position int64) ([]string, bool, error) {
	if decisions == nil || decisions.DB() == nil {
		return nil, false, errors.New("Decision evidence unavailable")
	}
	rows, err := store.Connection(ctx, decisions.DB()).QueryContext(ctx, `SELECT node_id FROM nodes WHERE meta_json->>'kind'='decision-evidence-reference' AND meta_json->>'decision_id'=$1 AND created_seq <= $2 AND (retired_seq IS NULL OR retired_seq > $2) ORDER BY node_id LIMIT $3`, decisionID, position, decisionObservationLimit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	complete := true
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, false, err
		}
		if len(ids) >= decisionObservationLimit {
			complete = false
			break
		}
		ids = append(ids, id)
	}
	if err = rows.Err(); err != nil {
		return nil, false, err
	}
	return ids, complete, nil
}

func readDecisionEvidence(ctx context.Context, tx store.Tx, decisionID string, position int64, ids []string) ([]decisionObservationEvidence, error) {
	result := make([]decisionObservationEvidence, 0, len(ids))
	for _, id := range ids {
		n, err := tx.GetNode(ctx, id, position)
		if err != nil {
			return nil, errors.New("Decision evidence reference unavailable")
		}
		reference, err := projectDecisionEvidence(n, decisionID)
		if err != nil {
			return nil, err
		}
		result = append(result, reference)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

func (s DecisionObservation) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet || r.URL.Path != "/v1/decision-observation" || s.Verifier == nil || s.People == nil || s.Decision == nil || s.Tenant == "" || s.Now == nil || s.CheckCredential == nil || s.CheckConnection == nil || s.CheckDecisionAuthority == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	q := r.URL.Query()
	one := func(k string) string {
		v := q[k]
		if len(v) != 1 || v[0] == "" || len(v[0]) > 512 {
			return ""
		}
		return v[0]
	}
	decisionID, authority, purpose := one("decision"), one("authority"), one("purpose")
	connections := r.Header.Values("Garden-Connection")
	if len(q) != 3 || decisionID == "" || authority == "" || purpose == "" || decisionID == "*" || authority == "*" || purpose == "*" || len(connections) != 1 || connections[0] == "" || len(connections[0]) > 200 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	ctx, err := s.Verifier.AuthenticateRequest(r, "ledger.observe-decision:decision")
	if err != nil || ctx == nil {
		if errors.Is(err, auth.ErrAuthenticationUnavailable) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		} else if errors.Is(err, auth.ErrIdentityBindingDenied) {
			http.Error(w, "restricted", http.StatusForbidden)
		} else {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
		}
		return
	}
	principal, ok := auth.FromContext(ctx)
	if !ok || principal.Tenant != s.Tenant || principal.Participant == "" {
		http.Error(w, "restricted", http.StatusForbidden)
		return
	}
	var observationGrant governance.Grant
	check := func() error {
		now := s.Now().UTC()
		if principal.ExpiresAt <= now.Unix() {
			return governance.ErrDecisionObservationDenied
		}
		if err := s.CheckCredential(ctx, principal, now); err != nil {
			return err
		}
		if err := s.CheckConnection(ctx, principal, connections[0], purpose, now); err != nil {
			return err
		}
		grant, err := governance.ResolveDecisionObservationGrant(ctx, s.People, authority, principal.Participant, decisionID, purpose, now)
		if err == nil {
			observationGrant = grant
		}
		return err
	}
	fail := func(err error) {
		if errors.Is(err, governance.ErrDecisionObservationDenied) || errors.Is(err, governance.ErrConnectionDenied) || errors.Is(err, store.ErrEntityNotVisible) {
			http.Error(w, "restricted", http.StatusForbidden)
		} else {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}
	}
	if err = check(); err != nil {
		fail(err)
		return
	}
	checkedGrant := observationGrant
	if err = s.CheckDecisionAuthority(ctx, s.Decision, s.Tenant); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	var response decisionObservationResponse
	err = store.ReadSnapshot(ctx, s.Decision.DB(), func(c context.Context) error {
		position, e := s.Decision.ResolveAsOf(c, domain.AsOf{})
		if e != nil {
			return e
		}
		tx, e := s.Decision.OpenTx(c)
		if e != nil {
			return e
		}
		defer tx.Rollback()
		n, e := tx.GetNode(c, decisionID, position)
		if e != nil {
			return e
		}
		record, e := projectDecisionRecord(n)
		if e != nil {
			return e
		}
		relationships, relationshipsComplete, e := readDecisionRelationships(c, tx, decisionID, position)
		if e != nil {
			return e
		}
		evidenceIDs, evidenceComplete, e := decisionEvidenceNodeIDs(c, s.Decision, decisionID, position)
		if e != nil {
			return e
		}
		evidence, e := readDecisionEvidence(c, tx, decisionID, position, evidenceIDs)
		if e != nil {
			return e
		}
		response = decisionObservationResponse{Tenant: s.Tenant, Ledger: "decision", Participant: principal.Participant, Position: position, Decision: record, Relationships: relationships, Evidence: evidence, Complete: relationshipsComplete && evidenceComplete}
		return nil
	})
	if err != nil {
		fail(err)
		return
	}
	if err = check(); err != nil {
		fail(err)
		return
	}
	if observationGrant.PolicyVersion != checkedGrant.PolicyVersion || observationGrant.TargetResource != checkedGrant.TargetResource || observationGrant.Purpose != checkedGrant.Purpose || observationGrant.RecordedPosition < checkedGrant.RecordedPosition {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	response.Disclosure = &observationDisclosure{AuthorityLedger: "people", Grant: authority, Policy: observationGrant.PolicyVersion, Purpose: purpose, InitialPosition: checkedGrant.RecordedPosition, FinalPosition: observationGrant.RecordedPosition}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}
