package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
)

func connectionTestExpectation(now time.Time) (string, string, string, []setupChange) {
	const tenant = "garden.synthetic"
	const participant = "software:development-participant"
	const connectionID = "connection:development"
	const manager = "grant:owner-manager"
	linkID := "link:connection:development"
	from, until := now.Add(-time.Minute).UTC(), now.Add(time.Hour).UTC()
	meta := map[string]interface{}{
		"kind":                 "trusted-connection",
		"tenant":               tenant,
		"participant":          participant,
		"target_ledger":        "product",
		"purpose":              "development-context",
		"actions":              []interface{}{"read"},
		"effective_from":       from.Format(time.RFC3339Nano),
		"effective_until":      until.Format(time.RFC3339Nano),
		"status":               "active",
		"management_authority": manager,
		"recorded_by":          "person:owner",
	}
	changes := []setupChange{
		{Kind: domain.ChangeCreateNode, NodeID: connectionID, Title: "Trusted Connection", Meta: meta},
		{Kind: domain.ChangeCreateLink, LinkID: linkID, FromNodeID: connectionID, ToNodeID: participant, LinkType: "connects-participant", Meta: map[string]interface{}{"tenant": tenant}},
	}
	return connectionID, linkID, manager, changes
}

func connectionTestOperation(connectionID, linkID, participant string, changes []setupChange, seq int64) domain.Operation {
	payloads := make([]domain.Change, 0, len(changes))
	for _, change := range changes {
		switch change.Kind {
		case domain.ChangeCreateNode, domain.ChangeAmendNode:
			payloads = append(payloads, domain.Change{Kind: change.Kind, Payload: map[string]interface{}{"node_id": change.NodeID, "title": change.Title, "meta": cloneTestMeta(change.Meta)}})
		case domain.ChangeCreateLink:
			payloads = append(payloads, domain.Change{Kind: change.Kind, Payload: map[string]interface{}{"link_id": change.LinkID, "from_node_id": connectionID, "to_node_id": participant, "type": change.LinkType, "meta": cloneTestMeta(change.Meta)}})
		case domain.ChangeRetireLink:
			payloads = append(payloads, domain.Change{Kind: change.Kind, Payload: map[string]interface{}{"link_id": change.LinkID}})
		}
	}
	return domain.Operation{ID: "op:connection", Seq: seq, ActorID: "person:owner", PlanID: "plan:connection", PlanHash: "sha256:connection", Changes: payloads}
}

func cloneTestMeta(meta map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{}, len(meta))
	for key, value := range meta {
		result[key] = value
	}
	return result
}

func TestConnectionReconciliationUsesAuthorityHistoryAfterLostResponse(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	connectionID, linkID, manager, changes := connectionTestExpectation(now)
	operation := connectionTestOperation(connectionID, linkID, "software:development-participant", changes, 1)
	verifier := auth.Verifier{PublicKey: public, Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Now: func() time.Time { return now }}
	committed := false
	historyCalls := 0
	postCalls := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := verifier.Authenticate(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "people.grant"); err != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/v1/administration/connections":
			postCalls++
			if r.Method != http.MethodPost {
				t.Error("connection request was not POST")
			}
			committed = true
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
		case "/v1/administration/authority-history":
			historyCalls++
			if r.Method != http.MethodGet || r.URL.Query().Get("manager_grant") != manager || r.URL.Query().Get("node_id") != connectionID || r.URL.Query().Get("link_id") != linkID {
				http.Error(w, "invalid history query", http.StatusBadRequest)
				return
			}
			operations := []domain.Operation{}
			if committed && historyCalls > 1 {
				operations = append(operations, operation)
			}
			_ = json.NewEncoder(w).Encode(operations)
		default:
			http.Error(w, "unexpected endpoint", http.StatusNotFound)
		}
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	dir := filepath.Join(t.TempDir(), "owner")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(dir, "service.crt")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]interface{}{"manager_grant": manager, "action": "issue", "connection": map[string]interface{}{"id": connectionID, "participant": "software:development-participant", "target_ledger": "product", "purpose": "development-context", "actions": []string{"read"}, "effective_from": now.Add(-time.Minute), "effective_until": now.Add(time.Hour)}})
	state := setupState{Service: server.URL, CertificateFingerprint: "fingerprint", CredentialID: "credential:connection", Expires: now.Add(time.Hour).Unix(), Steps: []setupStep{{ID: connectionID, Endpoint: "/v1/administration/connections", ManagerGrant: manager, Payload: payload, Changes: changes}}}
	if err := saveNamedSetup(dir, "connection-setup.json", state, true); err != nil {
		t.Fatal(err)
	}
	if err := reconcileSetup(context.Background(), dir, "connection-setup.json", server.URL, cert, private, now, &state); err == nil || !strings.Contains(err.Error(), "uncertain") {
		t.Fatalf("lost response not kept uncertain: %v", err)
	}
	if postCalls != 1 || state.Steps[0].Confirmed {
		t.Fatalf("lost response was not recorded as attempted: post=%d confirmed=%v", postCalls, state.Steps[0].Confirmed)
	}
	loaded, err := loadNamedSetup(dir, "connection-setup.json")
	if err != nil || !loaded.Steps[0].Attempted || loaded.Steps[0].Confirmed {
		t.Fatalf("attempted marker missing: %+v %v", loaded, err)
	}
	if err := reconcileSetup(context.Background(), dir, "connection-setup.json", server.URL, cert, private, now, &loaded); err == nil || !strings.Contains(err.Error(), "uncertain") {
		t.Fatalf("empty authority history treated as confirmation: %v", err)
	}
	if postCalls != 1 || historyCalls != 1 {
		t.Fatalf("unknown outcome retried or not inspected: post=%d history=%d", postCalls, historyCalls)
	}
	if err := reconcileSetup(context.Background(), dir, "connection-setup.json", server.URL, cert, private, now, &loaded); err != nil {
		t.Fatalf("exact history reconciliation: %v", err)
	}
	if postCalls != 1 || !loaded.Steps[0].Confirmed || loaded.Steps[0].EvidenceKind != "authority-history" {
		t.Fatalf("connection not reconciled from history: post=%d state=%+v", postCalls, loaded.Steps[0])
	}
	var evidence domain.Operation
	if err := json.Unmarshal(loaded.Steps[0].Evidence, &evidence); err != nil || evidence.ID != operation.ID {
		t.Fatalf("history evidence unavailable: %v %s", err, loaded.Steps[0].Evidence)
	}
	if err := reconcileSetup(context.Background(), dir, "connection-setup.json", server.URL, cert, private, now, &loaded); err != nil || postCalls != 1 {
		t.Fatalf("reconciled connection was retried: %v post=%d", err, postCalls)
	}
}

func TestConnectionReconciliationRejectsConflictingHistory(t *testing.T) {
	now := time.Now().UTC()
	connectionID, linkID, _, changes := connectionTestExpectation(now)
	operation := connectionTestOperation(connectionID, linkID, "software:development-participant", changes, 1)
	if !setupOperationMatches(operation, changes) {
		t.Fatal("exact connection operation rejected")
	}
	operation.Changes[1].Payload["to_node_id"] = "software:other"
	if setupOperationMatches(operation, changes) {
		t.Fatal("conflicting connection link accepted")
	}
	operation = connectionTestOperation(connectionID, linkID, "software:development-participant", changes, 1)
	operation.Changes[0].Payload["meta"].(map[string]interface{})["unexpected"] = true
	if setupOperationMatches(operation, changes) {
		t.Fatal("unexpected connection metadata accepted")
	}
	operation = connectionTestOperation(connectionID, linkID, "software:development-participant", changes, 1)
	operation.Changes = append(operation.Changes, domain.Change{Kind: domain.ChangeRetireNode, Payload: map[string]interface{}{"node_id": connectionID}})
	if setupOperationMatches(operation, changes) {
		t.Fatal("extra connection change accepted")
	}
}

func TestConnectionReconciliationValidatesDispatchReceipt(t *testing.T) {
	for _, test := range []struct {
		name      string
		conflict  bool
		wantError bool
	}{
		{name: "exact receipt"},
		{name: "conflicting receipt", conflict: true, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			connectionID, linkID, manager, changes := connectionTestExpectation(now)
			operation := connectionTestOperation(connectionID, linkID, "software:development-participant", changes, 1)
			if test.conflict {
				operation.Changes[1].Payload["to_node_id"] = "software:other"
			}
			verifier := auth.Verifier{PublicKey: public, Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Now: func() time.Time { return now }}
			postCalls := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := verifier.Authenticate(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "people.grant"); err != nil {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
				if r.URL.Path != "/v1/administration/connections" {
					http.Error(w, "unexpected endpoint", http.StatusNotFound)
					return
				}
				postCalls++
				_ = json.NewEncoder(w).Encode(operation)
			}))
			defer server.Close()
			dir := filepath.Join(t.TempDir(), "owner")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			cert := filepath.Join(dir, "service.crt")
			if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			state := setupState{Service: server.URL, CertificateFingerprint: "fingerprint", CredentialID: "credential:connection", Expires: now.Add(time.Hour).Unix(), Steps: []setupStep{{ID: connectionID, Endpoint: "/v1/administration/connections", ManagerGrant: manager, Payload: json.RawMessage(`{"action":"issue"}`), Changes: changes}}}
			if err := saveNamedSetup(dir, "connection-setup.json", state, true); err != nil {
				t.Fatal(err)
			}
			err = reconcileSetup(context.Background(), dir, "connection-setup.json", server.URL, cert, private, now, &state)
			if test.wantError {
				if err == nil || !strings.Contains(err.Error(), "conflicts") || state.Steps[0].Confirmed || postCalls != 1 {
					t.Fatalf("conflicting receipt not rejected: %v confirmed=%v post=%d", err, state.Steps[0].Confirmed, postCalls)
				}
				return
			}
			if err != nil || !state.Steps[0].Confirmed || state.Steps[0].EvidenceKind != "operation-receipt" || postCalls != 1 {
				t.Fatalf("exact receipt not accepted: %v state=%+v post=%d", err, state.Steps[0], postCalls)
			}
		})
	}
}

func TestConnectionReconciliationRejectsMismatchedStepIdentityBeforeDispatch(t *testing.T) {
	now := time.Now().UTC()
	_, _, manager, changes := connectionTestExpectation(now)
	dir := filepath.Join(t.TempDir(), "owner")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	state := setupState{Service: "https://127.0.0.1:1", CertificateFingerprint: "fingerprint", CredentialID: "credential:connection", Expires: now.Add(time.Hour).Unix(), Steps: []setupStep{{ID: "connection:other", Endpoint: "/v1/administration/connections", ManagerGrant: manager, Payload: json.RawMessage(`{"action":"issue"}`), Changes: changes}}}
	if err := saveNamedSetup(dir, "connection-setup.json", state, true); err != nil {
		t.Fatal(err)
	}
	if err := reconcileSetup(context.Background(), dir, "connection-setup.json", state.Service, "unused", nil, now, &state); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("mismatched connection step identity accepted: %v", err)
	}
	if state.Steps[0].Attempted || state.Steps[0].Confirmed {
		t.Fatalf("mismatched step was dispatched or confirmed: %+v", state.Steps[0])
	}
}

func TestConnectionReconciliationAcceptsExactRevocationFields(t *testing.T) {
	now := time.Now().UTC()
	connectionID, linkID, _, changes := connectionTestExpectation(now)
	revokedMeta := make(map[string]interface{}, len(changes[0].Meta))
	for key, value := range changes[0].Meta {
		revokedMeta[key] = value
	}
	revokedMeta["status"] = "revoked"
	revoke := []setupChange{
		{Kind: domain.ChangeAmendNode, NodeID: connectionID, Title: "Trusted Connection", Meta: revokedMeta, Revoked: true},
		{Kind: domain.ChangeRetireLink, LinkID: linkID},
	}
	operation := connectionTestOperation(connectionID, linkID, "software:development-participant", revoke, 2)
	actualMeta := operation.Changes[0].Payload["meta"].(map[string]interface{})
	actualMeta["revoked_at"] = now.Add(time.Second).Format(time.RFC3339Nano)
	actualMeta["revoked_by"] = "person:owner"
	if !setupOperationMatches(operation, revoke) {
		t.Fatal("exact revocation rejected")
	}
	operation.Changes[0].Payload["meta"].(map[string]interface{})["revoked_by"] = "person:other"
	if setupOperationMatches(operation, revoke) {
		t.Fatal("revocation with wrong actor accepted")
	}
	operation.Changes[0].Payload["meta"].(map[string]interface{})["revoked_by"] = "person:owner"
	operation.Changes[0].Payload["meta"].(map[string]interface{})["revoked_at"] = "not-a-time"
	if setupOperationMatches(operation, revoke) {
		t.Fatal("revocation with invalid timestamp accepted")
	}
}
