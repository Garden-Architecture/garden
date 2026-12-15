package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/store"
)

// This tests only the existing basis fence in a disposable, single-writer
// synthetic Ledger. It does not prove that a particular deployed writer uses
// these bytes, or that an audit absence can identify a rejected attempt.
func TestPositionBarrierSerializesPendingPlans(t *testing.T) {
	for _, barrierFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("barrier-first-%t", barrierFirst), func(t *testing.T) {
			_, dsn := database(t)
			st, err := store.NewPostgresStore(dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			key := []byte("0123456789abcdef0123456789abcdef")
			now := time.Now().UTC()
			principal := auth.Principal{Subject: "fixture", Participant: "participant:fixture", Tenant: "fixture", Issuer: "test", Audience: "garden", Scopes: []string{"ledger.plan", "ledger.apply", "ledger.read:product", "ledger.audit-identities:product"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
			verifier := auth.Verifier{Key: key, Issuer: "test", Audience: "garden", Now: func() time.Time { return now }}
			token := fixtureToken(t, principal, key)
			var mu sync.Mutex
			blockID := ""
			loserID := ""
			entered := make(chan struct{})
			loserArrived := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			var loserOnce sync.Once
			allow := func(ctx context.Context, req kernel.ApplyRequest, _ domain.Plan) error {
				p, ok := auth.FromContext(ctx)
				if !ok || p.Participant != req.ActorID || req.ResolutionID != "fixture-approved" {
					return fmt.Errorf("fixture authority denied")
				}
				mu.Lock()
				shouldBlock := req.PlanID == blockID
				mu.Unlock()
				if shouldBlock {
					once.Do(func() { close(entered) })
					select {
					case <-release:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				return nil
			}
			svc := kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), allow)
			handler := api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: svc, Store: st, Tenant: "fixture"}}}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				arrived := loserID != "" && r.Header.Get("X-Synthetic-Plan") == loserID
				mu.Unlock()
				if arrived {
					loserOnce.Do(func() { close(loserArrived) })
				}
				handler.ServeHTTP(w, r)
			}))
			defer server.Close()
			call := func(method, path string, input any) (int, []byte, error) {
				var b bytes.Buffer
				if input != nil {
					if e := json.NewEncoder(&b).Encode(input); e != nil {
						return 0, nil, e
					}
				}
				req, e := http.NewRequest(method, server.URL+"/v1/ledgers/product/"+path, &b)
				if e != nil {
					return 0, nil, e
				}
				req.Header.Set("Authorization", "Bearer "+token)
				req.Header.Set("Content-Type", "application/json")
				if payload, ok := input.(map[string]string); ok {
					req.Header.Set("X-Synthetic-Plan", payload["plan_id"])
				}
				resp, e := http.DefaultClient.Do(req)
				if e != nil {
					return 0, nil, e
				}
				defer resp.Body.Close()
				var out bytes.Buffer
				_, e = out.ReadFrom(resp.Body)
				return resp.StatusCode, out.Bytes(), e
			}
			makePlan := func(id string) domain.Plan {
				t.Helper()
				code, b, e := call("POST", "plan", map[string]any{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": "fixture"}}}})
				if e != nil || code != 200 {
					t.Fatalf("plan %s: %d %s %v", id, code, b, e)
				}
				var p domain.Plan
				if e = json.Unmarshal(b, &p); e != nil {
					t.Fatal(e)
				}
				return p
			}
			old := makePlan("node:old")
			barrier := makePlan("node:barrier")
			if old.AsOfSeq == nil || barrier.AsOfSeq == nil || *old.AsOfSeq != *barrier.AsOfSeq {
				t.Fatal("plans do not share a basis")
			}
			winner, loser := old, barrier
			if barrierFirst {
				winner, loser = barrier, old
			}
			mu.Lock()
			blockID = winner.ID
			loserID = loser.ID
			mu.Unlock()
			type result struct {
				code int
				body []byte
				err  error
			}
			done := make(chan result, 2)
			apply := func(p domain.Plan) {
				code, b, e := call("POST", "apply", map[string]string{"plan_id": p.ID, "plan_hash": p.Hash, "approval_id": "fixture-approved"})
				done <- result{code, b, e}
			}
			go apply(winner)
			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				t.Fatal("winner never entered effect boundary")
			}
			go apply(loser)
			select {
			case <-loserArrived:
			case <-time.After(10 * time.Second):
				t.Fatal("loser did not reach HTTP service")
			}
			// The winner holds the writer lock when the other request reaches the
			// service. Whichever is the barrier, the later claimant must go stale.
			close(release)
			a, b := <-done, <-done
			if a.err != nil || b.err != nil {
				t.Fatalf("transport: %v %v", a.err, b.err)
			}
			if !((a.code == 200 && b.code == 400) || (b.code == 200 && a.code == 400)) {
				t.Fatalf("one commit and one stale failure required: %d %s / %d %s", a.code, a.body, b.code, b.body)
			}
			auditReq := map[string]any{"candidates": []store.IdentityCandidate{{Kind: "node", ID: "node:old"}, {Kind: "node", ID: "node:barrier"}}}
			code, raw, e := call("POST", "identity-audit", auditReq)
			if e != nil || code != 200 {
				t.Fatalf("audit %d %s %v", code, raw, e)
			}
			var audit struct {
				Position int64                      `json:"position"`
				Entries  []store.IdentityAuditEntry `json:"entries"`
			}
			if e = json.Unmarshal(raw, &audit); e != nil {
				t.Fatal(e)
			}
			if audit.Position != *old.AsOfSeq+1 || len(audit.Entries) != 2 || audit.Entries[0].SeenInHistory == barrierFirst || audit.Entries[1].SeenInHistory != barrierFirst {
				t.Fatalf("incorrect history: %+v", audit)
			}
			code, raw, e = call("GET", "operation?plan_id="+url.QueryEscape(winner.ID), nil)
			if e != nil || code != 200 {
				t.Fatalf("receipt %d %s %v", code, raw, e)
			}
			var receipt domain.Operation
			if e = json.Unmarshal(raw, &receipt); e != nil || receipt.PlanID != winner.ID || receipt.PlanHash != winner.Hash {
				t.Fatalf("wrong receipt %+v %v", receipt, e)
			}
			code, raw, e = call("POST", "apply", map[string]string{"plan_id": winner.ID, "plan_hash": winner.Hash, "approval_id": "fixture-approved"})
			if e != nil || code != 200 {
				t.Fatalf("idempotent repeat %d %s %v", code, raw, e)
			}
			var repeat domain.Operation
			if e = json.Unmarshal(raw, &repeat); e != nil || repeat.ID != receipt.ID {
				t.Fatalf("repeat created different receipt %+v %v", repeat, e)
			}
			code, raw, e = call("POST", "apply", map[string]string{"plan_id": loser.ID, "plan_hash": loser.Hash, "approval_id": "fixture-approved"})
			if e != nil || code == 200 {
				t.Fatalf("stale plan later succeeded %d %s %v", code, raw, e)
			}
		})
	}
}
