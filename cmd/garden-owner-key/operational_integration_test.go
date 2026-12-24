package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/foundation"
	"garden.local/architecture/internal/gardengate"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
	"github.com/google/uuid"
	_ "github.com/lib/pq"
)

// These fixtures are confined to new schemas in the explicit loopback test DB.
func onboardingStore(t *testing.T) *store.PostgresStore {
	t.Helper()
	raw := os.Getenv("GARDEN_TEST_DATABASE_URL")
	if raw == "" {
		if os.Getenv("GARDEN_REQUIRE_POSTGRES") == "1" {
			t.Fatal("isolated PostgreSQL required")
		}
		t.Skip("isolated PostgreSQL not configured")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "postgres" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") || u.Path != "/garden_test" || u.User == nil || u.User.Username() != "garden_test" {
		t.Fatal("refusing non-synthetic test database")
	}
	admin, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	schema := "ga_onboard_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err = admin.Exec("CREATE SCHEMA " + schema); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Error(err)
		}
		admin.Close()
	})
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"0001_init.sql", "0002_proposal_resolutions.sql", "0003_operation_command_metadata.sql", "0004_recorded_time.sql", "0005_genesis.sql", "0006_genesis_authority.sql", "0007_ledger_identity.sql", "0008_optional_material_attributes.sql", "0009_authorization_evidence.sql", "0010_operation_validator_context.sql", "0011_validator_transition_guard.sql", "0012_initial_validator_guard.sql"} {
		body, e := os.ReadFile(filepath.Join("..", "..", "migrations", name))
		if e != nil {
			db.Close()
			t.Fatal(e)
		}
		if _, e = db.Exec(string(body)); e != nil {
			db.Close()
			t.Fatal(e)
		}
	}
	db.Close()
	st, err := store.NewPostgresStore(u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestSyntheticOwnerAndSoftwareOnboardingWithLostResponses(t *testing.T) {
	people, product, decisions := onboardingStore(t), onboardingStore(t), onboardingStore(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	current := now
	clock := func() time.Time { return current }
	founder := auth.Principal{Subject: "owner:local", Participant: "person:owner", Tenant: "garden.synthetic", Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Scopes: []string{"garden.genesis", "people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	founderToken, err := auth.SignEd25519(founder, private)
	if err != nil {
		t.Fatal(err)
	}
	founderCtx, err := (auth.Verifier{PublicKey: public, Issuer: founder.Issuer, Audience: founder.Audience, Now: clock}).Authenticate(context.Background(), founderToken, "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = foundation.EstablishLocalFoundation(founderCtx, people, product, founder.Tenant, founder.Participant, "grant:owner-manager", clock); err != nil {
		t.Fatal(err)
	}
	adminVerifier := auth.Verifier{PublicKey: public, Issuer: founder.Issuer, Audience: founder.Audience, Now: clock}
	credentialCheck := func(ctx context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(ctx, people, p, "product", at)
	}
	verifier := adminVerifier
	challenges := auth.NewChallenges(clock)
	verifier.ParticipantChallenges = challenges
	verifier.CheckCredential = credentialCheck
	participantPolicy := auth.AlgorithmPolicy{Version: "policy:synthetic-participant", EffectiveFrom: now.Add(-time.Hour), EffectiveUntil: now.Add(24 * time.Hour), ParticipantAlgorithms: []string{auth.ParticipantAlgorithmEd25519}}
	verifier.ParticipantPolicy = func(context.Context, auth.Principal, time.Time) (auth.AlgorithmPolicy, error) {
		return participantPolicy, nil
	}
	verifier.ParticipantKey = func(ctx context.Context, p auth.Principal, at time.Time) (auth.ParticipantKey, error) {
		return governance.ResolveParticipantKey(ctx, people, p, "product", at)
	}
	sources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: "product", Now: clock}
	gate := gardengate.PrincipalGate{Tenant: founder.Tenant, Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: clock}, Standing: productledger.StandingAuthorizer(people, product, clock), CheckCredential: credentialCheck}
	svc := kernel.NewServiceWithValidators(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize, map[string]kernel.ValidateEffect{productledger.ValidatorID: productledger.ValidateEffect, productledger.SelectedVersionValidatorID: productledger.ValidateSelectedVersionEffect})
	mux := http.NewServeMux()
	mux.Handle("/", api.Server{Verifier: verifier, Ledgers: map[string]api.Ledger{"product": {Service: svc, Store: product, Tenant: founder.Tenant}}})
	mux.Handle("/v1/administration/grants", api.GrantAdmin{Tenant: founder.Tenant, Verifier: adminVerifier, Manage: func(ctx context.Context, id, action string, g governance.Grant) (*domain.Operation, error) {
		return governance.ManageGrant(ctx, people, founder.Tenant, id, action, g, clock)
	}})
	mux.Handle("/v1/administration/credentials", api.CredentialAdmin{Tenant: founder.Tenant, Verifier: adminVerifier, Manage: func(ctx context.Context, id, target, action string, c governance.Credential) (*domain.Operation, error) {
		return governance.ManageCredential(ctx, people, founder.Tenant, id, target, action, c, clock)
	}})
	mux.Handle("/v1/administration/approvals", api.ApprovalAdmin{Tenant: founder.Tenant, Verifier: adminVerifier, Approve: func(ctx context.Context, r api.ApprovalRequest) (*domain.Operation, error) {
		return governance.Approve(ctx, people, decisions, founder.Tenant, r.ApprovalGrant, r.TargetLedger, r.DecisionID, r.PlanID, r.PlanHash, r.Executor, r.ExecutionGrant, r.Expires, clock)
	}})
	readNode := func(ctx context.Context, st *store.PostgresStore, id string) (*domain.Node, error) {
		pos, e := st.ResolveAsOf(ctx, domain.AsOf{})
		if e != nil {
			return nil, e
		}
		tx, e := st.OpenTx(ctx)
		if e != nil {
			return nil, e
		}
		defer tx.Rollback()
		return tx.GetNode(ctx, id, pos)
	}
	mux.Handle("/v1/administration/authority", api.AuthorityRead{Tenant: founder.Tenant, Verifier: adminVerifier, Lookup: func(ctx context.Context, grant, id string) (*domain.Node, error) {
		p, _ := auth.FromContext(ctx)
		ok, e := governance.CheckGrant(ctx, people, grant, p.Participant, "manage", "product", clock())
		if e != nil || !ok {
			return nil, fmt.Errorf("denied")
		}
		n, e := readNode(ctx, people, id)
		if e != nil {
			return nil, e
		}
		kind, _ := n.Meta["kind"].(string)
		if (kind != "authority-grant" && kind != "participant-credential") || n.Meta["target_ledger"] != "product" {
			return nil, fmt.Errorf("denied")
		}
		return n, nil
	}})
	mux.Handle("/v1/administration/approval", api.ApprovalRead{Tenant: founder.Tenant, Verifier: adminVerifier, Lookup: func(ctx context.Context, grant, id string) (*domain.Node, error) {
		p, _ := auth.FromContext(ctx)
		ok, e := governance.CheckGrant(ctx, people, grant, p.Participant, "approve", "product", clock())
		if e != nil || !ok {
			return nil, fmt.Errorf("denied")
		}
		n, e := readNode(ctx, decisions, id)
		if e != nil {
			return nil, e
		}
		if n.Meta["kind"] != "plan-approval" || n.Meta["target_ledger"] != "product" {
			return nil, fmt.Errorf("denied")
		}
		return n, nil
	}})
	lost := map[string]bool{"/v1/administration/grants": false, "/v1/administration/approvals": false, "/v1/ledgers/product/apply": false}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := lost[r.URL.Path]; ok && !lost[r.URL.Path] {
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, r)
			if rec.Code == http.StatusOK {
				lost[r.URL.Path] = true
				conn, _, e := w.(http.Hijacker).Hijack()
				if e != nil {
					t.Error(e)
					return
				}
				conn.Close()
				return
			}
			for k, values := range rec.Header() {
				for _, v := range values {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		mux.ServeHTTP(w, r)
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
	if err = setupOwner(context.Background(), dir, server.URL, cert, "fixture-pin", private, clock()); err == nil || !strings.Contains(err.Error(), "uncertain") {
		t.Fatalf("grant response loss not exposed: %v", err)
	}
	if err = setupOwner(context.Background(), dir, server.URL, cert, "fixture-pin", private, clock()); err != nil {
		t.Fatal(err)
	}
	if err = seedSynthetic(context.Background(), dir, server.URL, cert, "fixture-pin", private, clock()); err == nil || !strings.Contains(err.Error(), "approval outcome uncertain") {
		t.Fatalf("approval loss not exposed: %v", err)
	}
	if err = seedSynthetic(context.Background(), dir, server.URL, cert, "fixture-pin", private, clock()); err == nil || !strings.Contains(err.Error(), "effect outcome uncertain") {
		t.Fatalf("effect loss not exposed: %v", err)
	}
	if err = seedSynthetic(context.Background(), dir, server.URL, cert, "fixture-pin", private, clock()); err != nil {
		t.Fatal(err)
	}
	grant, err := setupParticipant(context.Background(), dir, server.URL, cert, "fixture-pin", private, clock())
	if err != nil {
		t.Fatal(err)
	}
	token, err := os.ReadFile(filepath.Join(dir, "synthetic-participant-token"))
	if err != nil {
		t.Fatal(err)
	}
	work := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "work:participant-fixture", "title": "Participant fixture", "meta": map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "work-item", "data": map[string]interface{}{"description": "Verify scoped participation", "snapshotMetadata": map[string]interface{}{"increment": "F1", "status": "planned"}}}}}
	link := domain.Intent{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:participant-fixture", "from_node_id": "job:synthetic", "to_node_id": "work:participant-fixture", "type": "contains"}}
	payload, _ := json.Marshal(map[string]interface{}{"intents": []domain.Intent{work, link}})
	result, err := productCall(context.Background(), server.URL, cert, strings.TrimSpace(string(token)), http.MethodPost, "/v1/ledgers/product/plan", payload)
	if err != nil {
		t.Fatal(err)
	}
	var plan domain.Plan
	if json.NewDecoder(bytes.NewReader(result)).Decode(&plan) != nil || plan.ID == "" {
		t.Fatal("participant plan unavailable")
	}
	payload, _ = json.Marshal(map[string]string{"plan_id": plan.ID, "plan_hash": plan.Hash, "approval_id": "standing:" + grant})
	result, err = productCall(context.Background(), server.URL, cert, strings.TrimSpace(string(token)), http.MethodPost, "/v1/ledgers/product/apply", payload)
	if err != nil {
		t.Fatal(err)
	}
	var op domain.Operation
	if json.NewDecoder(bytes.NewReader(result)).Decode(&op) != nil || op.Authorization == nil || op.Authorization.Reference != grant {
		t.Fatal("participant effect authority missing")
	}
	current = now.Add(2 * time.Hour)
	renewedGrant, err := renewExpiredParticipant(context.Background(), dir, server.URL, cert, "fixture-pin", private, clock())
	if err != nil || renewedGrant == grant {
		t.Fatalf("participant renewal failed: %v", err)
	}
	participantState, err := loadNamedSetup(dir, "synthetic-participant-setup.json")
	if err != nil || participantState.TokenFile == "" {
		t.Fatal("renewed participant state unavailable")
	}
	renewedToken, err := os.ReadFile(filepath.Join(dir, participantState.TokenFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = productCall(context.Background(), server.URL, cert, strings.TrimSpace(string(token)), http.MethodGet, "/v1/ledgers/product/operation?plan_id="+url.QueryEscape(plan.ID), nil); err == nil {
		t.Fatal("expired participant token remained usable")
	}
	if _, err = productCall(context.Background(), server.URL, cert, strings.TrimSpace(string(renewedToken)), http.MethodGet, "/v1/ledgers/product/operation?plan_id="+url.QueryEscape(plan.ID), nil); err != nil {
		t.Fatal("renewed participant token unavailable")
	}
	sourceState, err := os.ReadFile(filepath.Join(dir, "synthetic-participant-setup.json"))
	if err != nil {
		t.Fatal(err)
	}
	recoveryGrant, recoveryTokenName, err := recoveryParticipant(context.Background(), dir, server.URL, cert, "fixture-recovery-pin", "recovery-0123456789abcdef01234567", private, clock())
	if err != nil || recoveryGrant == renewedGrant {
		t.Fatalf("recovery participant unavailable: %v", err)
	}
	recoveryToken, err := os.ReadFile(filepath.Join(dir, recoveryTokenName))
	if err != nil {
		t.Fatal(err)
	}
	work.Payload["node_id"] = "work:recovery-fixture"
	link.Payload["link_id"] = "link:recovery-fixture"
	link.Payload["to_node_id"] = "work:recovery-fixture"
	payload, _ = json.Marshal(map[string]interface{}{"intents": []domain.Intent{work, link}})
	result, err = productCall(context.Background(), server.URL, cert, strings.TrimSpace(string(recoveryToken)), http.MethodPost, "/v1/ledgers/product/plan", payload)
	if err != nil || json.Unmarshal(result, &plan) != nil {
		t.Fatal("recovery participant plan unavailable")
	}
	payload, _ = json.Marshal(map[string]string{"plan_id": plan.ID, "plan_hash": plan.Hash, "approval_id": "standing:" + recoveryGrant})
	result, err = productCall(context.Background(), server.URL, cert, strings.TrimSpace(string(recoveryToken)), http.MethodPost, "/v1/ledgers/product/apply", payload)
	if err != nil || json.Unmarshal(result, &op) != nil || op.Authorization == nil || op.Authorization.Reference != recoveryGrant {
		t.Fatal("recovery participant effect denied")
	}
	afterState, err := os.ReadFile(filepath.Join(dir, "synthetic-participant-setup.json"))
	if err != nil || !bytes.Equal(sourceState, afterState) {
		t.Fatal("recovery enrollment changed source participant state")
	}
	recoveryID := "recovery-abcdef0123456789abcdef01"
	attempt := "attempt-111111111111111111111111"
	previousName := "synthetic-recovery-participant-abcdef0123456789abcdef01-attempt-111111111111111111111111.json"
	previousToken := "synthetic-participant-token-111111111111111111111111"
	previousGrant, err := setupParticipantWithSeedFingerprint(context.Background(), dir, server.URL, cert, "fixture-recovery-pin", "fixture-pin", private, clock(), previousName, previousToken)
	if err != nil {
		t.Fatal(err)
	}
	previousState, err := os.ReadFile(filepath.Join(dir, previousName))
	if err != nil {
		t.Fatal(err)
	}
	current = current.Add(2 * time.Hour)
	nextGrant, nextTokenName, err := renewRecoveredAttempt(context.Background(), dir, server.URL, cert, "fixture-recovery-pin", recoveryID, attempt, private, clock())
	if err != nil || nextGrant == previousGrant {
		t.Fatalf("recovered renewal: %v", err)
	}
	retainedState, err := os.ReadFile(filepath.Join(dir, previousName))
	if err != nil || !bytes.Equal(previousState, retainedState) {
		t.Fatal("recovery renewal changed prior state")
	}
	nextToken, err := os.ReadFile(filepath.Join(dir, nextTokenName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = productCall(context.Background(), server.URL, cert, strings.TrimSpace(string(nextToken)), http.MethodGet, "/v1/ledgers/product/operation?plan_id="+url.QueryEscape(plan.ID), nil); err != nil {
		t.Fatal("renewed recovery token rejected")
	}
	participantPublic, participantPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	normalizedParticipantKey, err := auth.NormalizeParticipantPublicKey(auth.ParticipantAlgorithmEd25519, participantPublic)
	if err != nil {
		t.Fatal(err)
	}
	keyGrant, bindingName, err := setupRecoveryKeyParticipant(context.Background(), dir, server.URL, cert, "fixture-recovery-pin", "recovery-999999999999999999999999", base64.StdEncoding.EncodeToString(participantPublic), 7, private, clock())
	if err != nil {
		t.Fatalf("owner key enrollment: %v", err)
	}
	bindingData, err := os.ReadFile(filepath.Join(dir, bindingName))
	if err != nil {
		t.Fatal(err)
	}
	var binding struct {
		CredentialID   string `json:"credential_id"`
		EffectiveUntil int64  `json:"effective_until"`
	}
	if json.Unmarshal(bindingData, &binding) != nil || binding.CredentialID == "" || binding.EffectiveUntil <= clock().Unix() {
		t.Fatal("key binding unavailable")
	}
	keyPrincipal := auth.Principal{CredentialID: binding.CredentialID, Subject: "software:local-participant", Participant: "software:synthetic-participant", Tenant: "garden.synthetic", Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Scopes: []string{"ledger.plan", "ledger.apply", "ledger.read:product"}, IssuedAt: clock().Unix(), ExpiresAt: clock().Add(4 * time.Minute).Unix(), KeyAlgorithm: normalizedParticipantKey.Algorithm, KeyFingerprint: normalizedParticipantKey.Fingerprint}
	keyChallenge, err := challenges.Issue()
	if err != nil {
		t.Fatal(err)
	}
	keyPrincipal.Challenge = keyChallenge
	keyToken, err := auth.SignEd25519(keyPrincipal, participantPrivate)
	if err != nil {
		t.Fatal(err)
	}
	work.Payload["node_id"] = "work:key-enrollment-fixture"
	link.Payload["link_id"] = "link:key-enrollment-fixture"
	link.Payload["to_node_id"] = "work:key-enrollment-fixture"
	payload, _ = json.Marshal(map[string]interface{}{"intents": []domain.Intent{work, link}})
	result, err = productCall(context.Background(), server.URL, cert, keyToken, http.MethodPost, "/v1/ledgers/product/plan", payload)
	if err != nil || json.Unmarshal(result, &plan) != nil {
		t.Fatal("key participant plan unavailable")
	}
	payload, _ = json.Marshal(map[string]string{"plan_id": plan.ID, "plan_hash": plan.Hash, "approval_id": "standing:" + keyGrant})
	keyPrincipal.Challenge, err = challenges.Issue()
	if err != nil {
		t.Fatal(err)
	}
	keyToken, err = auth.SignEd25519(keyPrincipal, participantPrivate)
	if err != nil {
		t.Fatal(err)
	}
	result, err = productCall(context.Background(), server.URL, cert, keyToken, http.MethodPost, "/v1/ledgers/product/apply", payload)
	if err != nil || json.Unmarshal(result, &op) != nil || op.Authorization == nil || op.Authorization.Reference != keyGrant {
		t.Fatal("key participant effect rejected")
	}
	keyEffectPlanID := plan.ID
	current = current.Add(6 * time.Minute)
	if _, err = productCall(context.Background(), server.URL, cert, keyToken, http.MethodGet, "/v1/ledgers/product/operation?plan_id="+url.QueryEscape(plan.ID), nil); err == nil {
		t.Fatal("expired short-lived proof accepted")
	}
	keyPrincipal.IssuedAt, keyPrincipal.ExpiresAt = clock().Unix(), clock().Add(4*time.Minute).Unix()
	keyPrincipal.Challenge, err = challenges.Issue()
	if err != nil {
		t.Fatal(err)
	}
	keyToken, err = auth.SignEd25519(keyPrincipal, participantPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = productCall(context.Background(), server.URL, cert, keyToken, http.MethodGet, "/v1/ledgers/product/operation?plan_id="+url.QueryEscape(plan.ID), nil); err != nil {
		t.Fatal("fresh participant proof rejected")
	}
	keyPrincipal.Challenge, err = challenges.Issue()
	if err != nil {
		t.Fatal(err)
	}
	keyToken, err = auth.SignEd25519(keyPrincipal, participantPrivate)
	if err != nil {
		t.Fatal(err)
	}
	work.Payload["node_id"] = "work:key-revoked-fixture"
	link.Payload["link_id"] = "link:key-revoked-fixture"
	link.Payload["to_node_id"] = "work:key-revoked-fixture"
	payload, _ = json.Marshal(map[string]interface{}{"intents": []domain.Intent{work, link}})
	result, err = productCall(context.Background(), server.URL, cert, keyToken, http.MethodPost, "/v1/ledgers/product/plan", payload)
	if err != nil || json.Unmarshal(result, &plan) != nil {
		t.Fatal("key revocation test plan unavailable")
	}
	adminPrincipal := founder
	adminPrincipal.Scopes = []string{"people.grant"}
	adminPrincipal.IssuedAt = clock().Unix()
	adminPrincipal.ExpiresAt = clock().Add(time.Minute).Unix()
	adminToken, err := auth.SignEd25519(adminPrincipal, private)
	if err != nil {
		t.Fatal(err)
	}
	adminCtx, err := adminVerifier.Authenticate(context.Background(), adminToken, "people.grant")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = governance.ManageGrant(adminCtx, people, founder.Tenant, "grant:owner-manager", "revoke", governance.Grant{ID: keyGrant, TargetLedger: "product"}, clock); err != nil {
		t.Fatal(err)
	}
	payload, _ = json.Marshal(map[string]string{"plan_id": plan.ID, "plan_hash": plan.Hash, "approval_id": "standing:" + keyGrant})
	keyPrincipal.Challenge, err = challenges.Issue()
	if err != nil {
		t.Fatal(err)
	}
	keyToken, err = auth.SignEd25519(keyPrincipal, participantPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = productCall(context.Background(), server.URL, cert, keyToken, http.MethodPost, "/v1/ledgers/product/apply", payload); err == nil {
		t.Fatal("participant proof overrode grant revocation")
	}
	if _, err = governance.ManageCredential(adminCtx, people, founder.Tenant, "grant:owner-manager", "product", "revoke", governance.Credential{ID: binding.CredentialID}, clock); err != nil {
		t.Fatal(err)
	}
	keyPrincipal.IssuedAt, keyPrincipal.ExpiresAt = clock().Unix(), clock().Add(4*time.Minute).Unix()
	keyPrincipal.Challenge, err = challenges.Issue()
	if err != nil {
		t.Fatal(err)
	}
	keyToken, _ = auth.SignEd25519(keyPrincipal, participantPrivate)
	if _, err = productCall(context.Background(), server.URL, cert, keyToken, http.MethodGet, "/v1/ledgers/product/operation?plan_id="+url.QueryEscape(keyEffectPlanID), nil); err == nil {
		t.Fatal("revoked key binding accepted a fresh proof")
	}
	revocationID := "recovery-888888888888888888888888"
	_, secondBindingName, err := setupRecoveryKeyParticipant(context.Background(), dir, server.URL, cert, "fixture-recovery-pin", revocationID, base64.StdEncoding.EncodeToString(participantPublic), 7, private, clock())
	if err != nil {
		t.Fatal(err)
	}
	secondBindingData, err := os.ReadFile(filepath.Join(dir, secondBindingName))
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(secondBindingData, &binding) != nil {
		t.Fatal("second key binding unavailable")
	}
	keyPrincipal.CredentialID = binding.CredentialID
	keyPrincipal.Challenge, err = challenges.Issue()
	if err != nil {
		t.Fatal(err)
	}
	keyToken, err = auth.SignEd25519(keyPrincipal, participantPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = productCall(context.Background(), server.URL, cert, keyToken, http.MethodGet, "/v1/ledgers/product/operation?plan_id="+url.QueryEscape(keyEffectPlanID), nil); err != nil {
		t.Fatal("second key credential rejected")
	}
	if err = revokeRecoveryKeyParticipant(context.Background(), dir, server.URL, cert, "fixture-recovery-pin", revocationID, private, clock()); err != nil {
		t.Fatalf("owner key revocation failed: %v", err)
	}
	if err = revokeRecoveryKeyParticipant(context.Background(), dir, server.URL, cert, "fixture-recovery-pin", revocationID, private, clock()); err != nil {
		t.Fatalf("owner key revocation retry failed: %v", err)
	}
	keyPrincipal.Challenge, err = challenges.Issue()
	if err != nil {
		t.Fatal(err)
	}
	keyToken, err = auth.SignEd25519(keyPrincipal, participantPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = productCall(context.Background(), server.URL, cert, keyToken, http.MethodGet, "/v1/ledgers/product/operation?plan_id="+url.QueryEscape(keyEffectPlanID), nil); err == nil {
		t.Fatal("owner-revoked key accepted")
	}
	if err = os.WriteFile(filepath.Join(dir, "issuer.key"), []byte(base64.StdEncoding.EncodeToString(private)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = createRecoveryKey(dir, clock()); err != nil {
		t.Fatal(err)
	}
	keyArchive := filepath.Join(filepath.Dir(dir), "synthetic-owner-keys.json")
	restoredOwner := filepath.Join(filepath.Dir(dir), ".garden-owner-recovery-test-aaaaaaaaaaaaaaaaaaaaaaaa")
	serverDigest := sha256.Sum256(server.Certificate().Raw)
	if _, err = rehearseOwnerBackup(context.Background(), filepath.Dir(dir), dir, keyArchive, restoredOwner, server.URL, cert, fmt.Sprintf("%x", serverDigest), "synthetic-only-passphrase", clock()); err != nil {
		t.Fatalf("owner backup rehearsal: %v", err)
	}
	if err = revokeParticipant(context.Background(), dir, server.URL, cert, "fixture-pin", private, clock()); err != nil {
		t.Fatal(err)
	}
	if _, err = productCall(context.Background(), server.URL, cert, strings.TrimSpace(string(renewedToken)), http.MethodGet, "/v1/ledgers/product/operation?plan_id="+url.QueryEscape(plan.ID), nil); err == nil {
		t.Fatal("revoked participant credential remained usable")
	}
	if err = revokeParticipant(context.Background(), dir, server.URL, cert, "fixture-pin", private, clock()); err != nil {
		t.Fatalf("revocation retry: %v", err)
	}
	// Transition uses separate short-lived owner state and reconciles each lost
	// response instead of repeating authority, approval or effect blindly.
	for endpoint := range lost {
		lost[endpoint] = false
	}
	for _, expected := range []string{"uncertain", "approval outcome uncertain", "effect outcome uncertain"} {
		if _, err = syntheticValidatorTransition(context.Background(), dir, server.URL, cert, "fixture-pin", private, clock()); err == nil || !strings.Contains(err.Error(), expected) {
			t.Fatalf("transition uncertainty %q: %v", expected, err)
		}
	}
	op, err = syntheticValidatorTransition(context.Background(), dir, server.URL, cert, "fixture-pin", private, clock())
	if err != nil || op.ValidatorID != productledger.ValidatorID || len(op.Changes) != 1 || op.Changes[0].Kind != domain.ChangeActivateValidator {
		t.Fatalf("governed validator transition: %+v %v", op, err)
	}
	again, err := syntheticValidatorTransition(context.Background(), dir, server.URL, cert, "fixture-pin", private, clock())
	if err != nil || again.ID != op.ID {
		t.Fatalf("transition retry: %+v %v", again, err)
	}
	if _, _, err = setupSourceKeyParticipant(context.Background(), dir, server.URL, cert, "wrong-pin", base64.StdEncoding.EncodeToString(participantPublic), private, clock()); err == nil {
		t.Fatal("source enrollment accepted mismatched service identity")
	}
	lost["/v1/administration/grants"] = false
	if _, _, err = setupSourceKeyParticipant(context.Background(), dir, server.URL, cert, "fixture-pin", base64.StdEncoding.EncodeToString(participantPublic), private, clock()); err == nil || !strings.Contains(err.Error(), "uncertain") {
		t.Fatalf("source grant uncertainty: %v", err)
	}
	lost["/v1/administration/credentials"] = false
	if _, _, err = setupSourceKeyParticipant(context.Background(), dir, server.URL, cert, "fixture-pin", base64.StdEncoding.EncodeToString(participantPublic), private, clock()); err == nil || !strings.Contains(err.Error(), "uncertain") {
		t.Fatalf("source credential uncertainty: %v", err)
	}
	sourceGrant, sourceBinding, err := setupSourceKeyParticipant(context.Background(), dir, server.URL, cert, "fixture-pin", base64.StdEncoding.EncodeToString(participantPublic), private, clock())
	if err != nil {
		t.Fatalf("source enrollment: %v", err)
	}
	againGrant, againBinding, err := setupSourceKeyParticipant(context.Background(), dir, server.URL, cert, "fixture-pin", base64.StdEncoding.EncodeToString(participantPublic), private, clock())
	if err != nil || againGrant != sourceGrant || againBinding != sourceBinding {
		t.Fatalf("source enrollment retry: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, sourceBinding))
	if err != nil || json.Unmarshal(data, &binding) != nil {
		t.Fatalf("source binding: %v", err)
	}
	keyPrincipal.CredentialID = binding.CredentialID
	keyPrincipal.Scopes = []string{"ledger.plan", "ledger.apply", "ledger.read:product", "ledger.audit-identities:product", "ledger.stage-material:product"}
	keyPrincipal.IssuedAt, keyPrincipal.ExpiresAt = clock().Unix(), clock().Add(4*time.Minute).Unix()
	keyPrincipal.Challenge, err = challenges.Issue()
	if err != nil {
		t.Fatal(err)
	}
	keyToken, err = auth.SignEd25519(keyPrincipal, participantPrivate)
	if err != nil {
		t.Fatal(err)
	}
	state, err := loadNamedSeed(dir, "synthetic-validator-transition.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = productCall(context.Background(), server.URL, cert, keyToken, http.MethodGet, "/v1/ledgers/product/operation?plan_id="+url.QueryEscape(state.Plan.ID), nil); err != nil {
		t.Fatalf("source participant history: %v", err)
	}
	if err = ledgeridentity.RequireActiveValidator(context.Background(), product, productledger.SelectedVersionValidatorID); err != nil {
		t.Fatal(err)
	}
}
