package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/store"
)

type decisionObservationTestTx struct {
	store.Tx
	nodes map[string]*domain.Node
	links []domain.Link
}

func (t *decisionObservationTestTx) GetNode(_ context.Context, id string, _ int64) (*domain.Node, error) {
	node, ok := t.nodes[id]
	if !ok {
		return nil, store.ErrEntityNotVisible
	}
	return node, nil
}

func (t *decisionObservationTestTx) GetLinksFrom(_ context.Context, nodeID string, namespaceID *string, linkType *string, _ int64) ([]domain.Link, error) {
	return t.linksFor(nodeID, namespaceID, linkType, true), nil
}

func (t *decisionObservationTestTx) GetLinksTo(_ context.Context, nodeID string, namespaceID *string, linkType *string, _ int64) ([]domain.Link, error) {
	return t.linksFor(nodeID, namespaceID, linkType, false), nil
}

func (t *decisionObservationTestTx) linksFor(nodeID string, namespaceID, linkType *string, from bool) []domain.Link {
	result := make([]domain.Link, 0)
	for _, link := range t.links {
		if from && link.FromNodeID != nodeID || !from && link.ToNodeID != nodeID {
			continue
		}
		if namespaceID != nil && (link.NamespaceID == nil || *link.NamespaceID != *namespaceID) {
			continue
		}
		if linkType != nil && link.Type != *linkType {
			continue
		}
		result = append(result, link)
	}
	return result
}

func TestProjectDecisionRecordDisclosesOnlyBoundedAttributes(t *testing.T) {
	resolution := &domain.Node{ID: "decision:one", Title: "Bounded resolution", Meta: map[string]interface{}{
		"ledger_id": "decision", "resource_type": "resolution", "schema_version": "1.0.0",
		"data": map[string]interface{}{
			"summary": "Approve the bounded change", "reason": "The conditions support approval", "outcome": "approved",
			"conditions": []interface{}{"condition one"}, "provenance": map[string]interface{}{"private": "private provenance"},
			"authorityReport": "private authority report", "policyReport": "private policy report", "unexpected": "do not disclose",
		},
	}}
	record, err := projectDecisionRecord(resolution)
	if err != nil {
		t.Fatal(err)
	}
	if record.ID != "decision:one" || record.Name != "Bounded resolution" || record.Type != "resolution" {
		t.Fatalf("unexpected Decision identity: %+v", record)
	}
	if record.Attributes["summary"] != "Approve the bounded change" || record.Attributes["rationale"] != "The conditions support approval" || record.Attributes["outcome"] != "approved" {
		t.Fatalf("safe Decision attributes missing: %+v", record.Attributes)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"private provenance", "private authority report", "private policy report", "do not disclose"} {
		if strings.Contains(string(encoded), private) {
			t.Fatalf("Decision projection disclosed %q: %s", private, encoded)
		}
	}

	approval := &domain.Node{ID: "decision:approval", Title: "Approval", Meta: map[string]interface{}{
		"kind": "plan-approval", "outcome": "approved", "plan_id": "plan:one", "plan_hash": strings.Repeat("a", 64),
		"approver": "person:approver", "executor": "person:executor", "approval_grant": "grant:secret-approval",
		"authority_version": "grant:secret-execution", "observation_authority": "grant:secret-observer",
	}}
	record, err = projectDecisionRecord(approval)
	if err != nil {
		t.Fatal(err)
	}
	if record.Type != "plan-approval" || record.Attributes["plan_id"] != "plan:one" || record.Attributes["approver"] != "person:approver" {
		t.Fatalf("governance Decision projection incomplete: %+v", record.Attributes)
	}
	encoded, _ = json.Marshal(record)
	for _, authority := range []string{"grant:secret-approval", "grant:secret-execution", "grant:secret-observer"} {
		if strings.Contains(string(encoded), authority) {
			t.Fatalf("Decision projection disclosed authority reference %q: %s", authority, encoded)
		}
	}
}

func TestProjectDecisionRecordRejectsNonDecisionAndMalformedRecords(t *testing.T) {
	product := &domain.Node{ID: "product:one", Title: "Product", Meta: map[string]interface{}{"ledger_id": "product", "resource_type": "product", "schema_version": "1.0.0", "data": map[string]interface{}{"description": "independently protected"}}}
	if _, err := projectDecisionRecord(product); !errors.Is(err, governance.ErrDecisionObservationDenied) {
		t.Fatalf("Product record accepted as Decision: %v", err)
	}
	reference := &domain.Node{ID: "evidence-ref:one", Title: "Evidence reference", Meta: map[string]interface{}{"kind": "decision-evidence-reference", "decision_id": "decision:one"}}
	if _, err := projectDecisionRecord(reference); !errors.Is(err, governance.ErrDecisionObservationDenied) {
		t.Fatalf("evidence reference accepted as primary Decision: %v", err)
	}
	malformed := &domain.Node{ID: "decision:bad", Title: "Malformed", Meta: map[string]interface{}{"ledger_id": "decision", "resource_type": "resolution", "schema_version": "1.0.0", "data": "not a map"}}
	if _, err := projectDecisionRecord(malformed); err == nil || errors.Is(err, governance.ErrDecisionObservationDenied) {
		t.Fatalf("malformed Decision was not treated as unavailable: %v", err)
	}
}

func TestDecisionObservationRelationshipsAndEvidenceStayReferences(t *testing.T) {
	decision := &domain.Node{ID: "decision:one", Title: "Resolution", Meta: map[string]interface{}{"ledger_id": "decision", "resource_type": "resolution", "schema_version": "1.0.0", "data": map[string]interface{}{"summary": "Resolved"}}}
	evidenceReference := &domain.Node{ID: "evidence-ref:one", Title: "Decision evidence reference", Meta: map[string]interface{}{
		"kind": "decision-evidence-reference", "decision_id": "decision:one", "decision_position": float64(3),
		"content_ledger": "content", "evidence_id": "content:evidence:one", "evidence_version": "v1",
		"content_position": float64(8), "recorded_by": "person:recorder", "observation_authority": "grant:secret-observer",
	}}
	tx := &decisionObservationTestTx{nodes: map[string]*domain.Node{"decision:one": decision, "evidence-ref:one": evidenceReference}, links: []domain.Link{
		{ID: "link:supersedes", FromNodeID: "decision:older", ToNodeID: "decision:one", Type: "supersedes"},
		{ID: "link:evidenced-by", FromNodeID: "decision:one", ToNodeID: "content:evidence:one", Type: "evidenced-by"},
		{ID: "link:decides", FromNodeID: "decision:one", ToNodeID: "product:goal", Type: "decides"},
		{ID: "link:unrelated", FromNodeID: "decision:one", ToNodeID: "product:unrelated", Type: "contains"},
	}}
	relationships, complete, err := readDecisionRelationships(context.Background(), tx, "decision:one", 10)
	if err != nil || !complete {
		t.Fatalf("relationships unavailable: %v complete=%v", err, complete)
	}
	if len(relationships) != 3 || relationships[0].LinkID != "link:decides" || relationships[1].LinkID != "link:evidenced-by" || relationships[2].LinkID != "link:supersedes" {
		t.Fatalf("unexpected bounded relationships: %+v", relationships)
	}
	if relationships[1].FromNodeID != "decision:one" || relationships[1].ToNodeID != "content:evidence:one" || relationships[1].Direction != "outgoing" {
		t.Fatalf("relationship reference altered: %+v", relationships[1])
	}
	evidence, err := readDecisionEvidence(context.Background(), tx, "decision:one", 10, []string{"evidence-ref:one"})
	if err != nil || len(evidence) != 1 {
		t.Fatalf("evidence references unavailable: %v %+v", err, evidence)
	}
	if evidence[0].EvidenceID != "content:evidence:one" || evidence[0].EvidenceVersion != "v1" || evidence[0].DecisionPosition != 3 || evidence[0].ContentPosition != 8 || evidence[0].RecordedBy != "person:recorder" {
		t.Fatalf("evidence reference projection altered: %+v", evidence[0])
	}
	encoded, _ := json.Marshal(evidence)
	if strings.Contains(string(encoded), "grant:secret-observer") {
		t.Fatalf("evidence projection disclosed observation authority: %s", encoded)
	}
	if _, err = readDecisionEvidence(context.Background(), tx, "decision:one", 10, []string{"evidence-ref:missing"}); err == nil || errors.Is(err, store.ErrEntityNotVisible) {
		t.Fatalf("inconsistent evidence reference was not unavailable: %v", err)
	}
	malformedEvidence := &domain.Node{ID: "evidence-ref:bad", Title: "Bad", Meta: map[string]interface{}{
		"kind": "decision-evidence-reference", "decision_id": "decision:one", "content_ledger": "content",
		"evidence_id": "content:evidence", "evidence_version": "v1", "decision_position": "not-a-position", "content_position": float64(1),
	}}
	if _, err = projectDecisionEvidence(malformedEvidence, "decision:one"); err == nil {
		t.Fatal("malformed evidence reference accepted")
	}
	otherLedger := *malformedEvidence
	otherLedger.Meta = map[string]interface{}{"kind": "decision-evidence-reference", "decision_id": "decision:one", "content_ledger": "product", "evidence_id": "content:evidence", "evidence_version": "v1", "decision_position": float64(3), "content_position": float64(1)}
	if _, err = projectDecisionEvidence(&otherLedger, "decision:one"); err == nil {
		t.Fatal("cross-Ledger evidence reference accepted")
	}
}

func TestDecisionObservationRelationshipCapIsDeterministic(t *testing.T) {
	links := make([]domain.Link, 0, 105)
	for index := 105; index >= 1; index-- {
		links = append(links, domain.Link{ID: fmt.Sprintf("link:%03d", index), FromNodeID: "decision:one", ToNodeID: fmt.Sprintf("decision:other:%03d", index), Type: "decides"})
	}
	tx := &decisionObservationTestTx{links: links}
	relationships, complete, err := readDecisionRelationships(context.Background(), tx, "decision:one", 10)
	if err != nil {
		t.Fatal(err)
	}
	if complete || len(relationships) != decisionObservationLimit || relationships[0].LinkID != "link:001" || relationships[decisionObservationLimit-1].LinkID != "link:100" {
		t.Fatalf("bounded relationship window changed: complete=%v len=%d first=%s last=%s", complete, len(relationships), relationships[0].LinkID, relationships[len(relationships)-1].LinkID)
	}
}

func TestDecisionObservationHandlerStructuredOutcomes(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token := func(scopes []string, tenant string, expires time.Time) string {
		principal := auth.Principal{CredentialID: "credential:reader", Subject: "reader", Participant: "software:reader", Tenant: tenant, Issuer: "issuer", Audience: "garden", Scopes: scopes, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: expires.Unix()}
		signed, signErr := auth.SignEd25519(principal, private)
		if signErr != nil {
			t.Fatal(signErr)
		}
		return signed
	}
	connectionFailure := error(nil)
	credentialFailure := error(nil)
	handler := DecisionObservation{
		Verifier: auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }},
		People:   &store.PostgresStore{}, Decision: &store.PostgresStore{}, Tenant: "garden", Now: func() time.Time { return now },
		CheckCredential: func(context.Context, auth.Principal, time.Time) error { return credentialFailure },
		CheckConnection: func(context.Context, auth.Principal, string, string, time.Time) error { return connectionFailure },
		CheckDecisionAuthority: func(context.Context, *store.PostgresStore, string) error {
			t.Fatal("Decision authority checked before credential and connection")
			return nil
		},
	}
	request := func(method, decisionID, purpose, bearer, connection string) *httptest.ResponseRecorder {
		values := url.Values{}
		if decisionID != "" {
			values.Set("decision", decisionID)
		}
		if purpose != "" {
			values.Set("purpose", purpose)
		}
		if decisionID != "" || purpose != "" {
			values.Set("authority", "grant:decision")
		}
		req := httptest.NewRequest(method, "/v1/decision-observation?"+values.Encode(), nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if connection != "" {
			req.Header.Set("Garden-Connection", connection)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	validScope := []string{"ledger.observe-decision:decision"}
	validToken := token(validScope, "garden", now.Add(5*time.Minute))
	if rec := request(http.MethodGet, "", "", validToken, "connection:reader"); rec.Code != http.StatusBadRequest {
		t.Fatalf("incomplete request=%d", rec.Code)
	}
	if rec := request(http.MethodPost, "decision:one", "review", validToken, "connection:reader"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("wrong method=%d", rec.Code)
	}
	if rec := request(http.MethodGet, "decision:one", "review", "", "connection:reader"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing authentication=%d", rec.Code)
	}
	if rec := request(http.MethodGet, "decision:one", "review", token(validScope, "other", now.Add(5*time.Minute)), "connection:reader"); rec.Code != http.StatusForbidden {
		t.Fatalf("wrong tenant=%d", rec.Code)
	}
	if rec := request(http.MethodGet, "decision:one", "review", token(validScope, "garden", now.Add(-time.Second)), "connection:reader"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired token=%d", rec.Code)
	}
	if rec := request(http.MethodGet, "decision:one", "review", token([]string{"ledger.observe-product:product"}, "garden", now.Add(5*time.Minute)), "connection:reader"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong observation scope=%d %s", rec.Code, rec.Body.String())
	}
	connectionFailure = governance.ErrConnectionDenied
	if rec := request(http.MethodGet, "decision:one", "review", validToken, "connection:reader"); rec.Code != http.StatusForbidden {
		t.Fatalf("denied connection=%d", rec.Code)
	}
	connectionFailure = context.Canceled
	if rec := request(http.MethodGet, "decision:one", "review", validToken, "connection:reader"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable connection=%d", rec.Code)
	}
	connectionFailure = nil
	credentialFailure = governance.ErrDecisionObservationDenied
	if rec := request(http.MethodGet, "decision:one", "review", validToken, "connection:reader"); rec.Code != http.StatusForbidden {
		t.Fatalf("denied credential=%d", rec.Code)
	}
}
