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

func TestSyntheticSeedReconcilesLostApprovalAndEffect(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	verifier := auth.Verifier{PublicKey: public, Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Now: func() time.Time { return now }}
	intents := seedIntents()
	changes := make([]domain.Change, len(intents))
	for i, intent := range intents {
		changes[i] = domain.Change{Kind: intent.Kind, Payload: intent.Payload}
	}
	plan := domain.Plan{ID: "plan:synthetic", ActorID: "person:owner", Intents: intents, Expanded: changes, Hash: "sha256:fixture"}
	if !validSeedPlan(&plan) {
		t.Fatal("fixture plan invalid")
	}
	tampered := plan
	tampered.Expanded = append([]domain.Change(nil), plan.Expanded...)
	tampered.Expanded[0] = domain.Change{Kind: domain.ChangeRetireNode, Payload: map[string]interface{}{"node_id": "product:synthetic"}}
	if validSeedPlan(&tampered) {
		t.Fatal("unintended effect accepted for approval")
	}
	var approval *domain.Node
	var effect *domain.Operation
	approvalCount, effectCount := 0, 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope := "ledger.apply"
		switch r.URL.Path {
		case "/v1/ledgers/product/plan":
			scope = "ledger.plan"
		case "/v1/ledgers/product/operation":
			scope = "ledger.read:product"
		case "/v1/administration/approvals", "/v1/administration/approval":
			scope = "decision.approve"
		}
		if _, e := verifier.Authenticate(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), scope); e != nil {
			t.Error(e)
			http.Error(w, "forbidden", 403)
			return
		}
		switch r.URL.Path {
		case "/v1/ledgers/product/plan":
			_ = json.NewEncoder(w).Encode(plan)
		case "/v1/administration/approvals":
			var req struct {
				ApprovalGrant  string    `json:"approval_grant"`
				Target         string    `json:"target_ledger"`
				ID             string    `json:"decision_id"`
				PlanID         string    `json:"plan_id"`
				PlanHash       string    `json:"plan_hash"`
				Executor       string    `json:"executor"`
				ExecutionGrant string    `json:"execution_grant"`
				Expires        time.Time `json:"expires"`
			}
			if json.NewDecoder(r.Body).Decode(&req) != nil {
				http.Error(w, "invalid", 400)
				return
			}
			approvalCount++
			approval = &domain.Node{ID: req.ID, Meta: map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_id": req.PlanID, "plan_hash": req.PlanHash, "approver": "person:owner", "executor": req.Executor, "authority_version": req.ExecutionGrant, "approval_grant": req.ApprovalGrant, "target_ledger": req.Target, "expires_at": req.Expires.UTC().Format(time.RFC3339Nano)}}
			conn, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error(e)
				return
			}
			conn.Close()
		case "/v1/administration/approval":
			if approval == nil {
				http.Error(w, "unavailable", 403)
				return
			}
			_ = json.NewEncoder(w).Encode(approval)
		case "/v1/ledgers/product/apply":
			var req struct {
				ApprovalID string `json:"approval_id"`
			}
			if json.NewDecoder(r.Body).Decode(&req) != nil {
				http.Error(w, "invalid", 400)
				return
			}
			effectCount++
			effect = &domain.Operation{ID: "op:effect", Seq: 1, ActorID: "person:owner", PlanID: plan.ID, PlanHash: plan.Hash, Changes: changes, Authorization: &domain.AuthorizationEvidence{Reference: req.ApprovalID}}
			conn, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error(e)
				return
			}
			conn.Close()
		case "/v1/ledgers/product/operation":
			if effect == nil {
				http.Error(w, "unavailable", 400)
				return
			}
			_ = json.NewEncoder(w).Encode(effect)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	dir := filepath.Join(t.TempDir(), "owner")
	if err = os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(dir, "service.crt")
	if err = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	setup := setupState{Service: server.URL, CertificateFingerprint: "fingerprint", CredentialID: "credential:owner", Expires: now.Add(time.Hour).Unix(), Steps: []setupStep{{ID: "grant:approve", Confirmed: true}, {ID: "grant:execute", Confirmed: true}, {ID: "credential:owner", Confirmed: true}}}
	if err = saveSetup(dir, setup, true); err != nil {
		t.Fatal(err)
	}
	principal := auth.Principal{CredentialID: setup.CredentialID, Subject: "owner:local", Participant: "person:owner", Tenant: "garden.synthetic", Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Scopes: []string{"ledger.plan", "ledger.apply", "ledger.read:product"}, IssuedAt: now.Unix(), ExpiresAt: setup.Expires}
	token, err := auth.SignEd25519(principal, private)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "synthetic-owner-token"), []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
	if err = seedSynthetic(context.Background(), dir, server.URL, cert, "fingerprint", private, now); err == nil || !strings.Contains(err.Error(), "approval outcome uncertain") {
		t.Fatalf("lost approval not reported: %v", err)
	}
	if err = seedSynthetic(context.Background(), dir, server.URL, cert, "fingerprint", private, now); err == nil || !strings.Contains(err.Error(), "effect outcome uncertain") {
		t.Fatalf("lost effect not reported: %v", err)
	}
	if err = seedSynthetic(context.Background(), dir, server.URL, cert, "fingerprint", private, now); err != nil {
		t.Fatal(err)
	}
	if err = seedSynthetic(context.Background(), dir, server.URL, cert, "fingerprint", private, now); err != nil {
		t.Fatal(err)
	}
	if approvalCount != 1 || effectCount != 1 {
		t.Fatalf("duplicate facts: approval %d effect %d", approvalCount, effectCount)
	}
}
