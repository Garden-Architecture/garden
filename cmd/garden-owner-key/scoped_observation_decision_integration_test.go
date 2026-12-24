package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/decisionledger"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/foundation"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/store"
)

func startDecisionObservationService(t *testing.T, binary string, env []string) string {
	t.Helper()
	command := exec.Command(binary)
	command.Env = env
	pipe, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if command.ProcessState == nil {
			_ = command.Process.Signal(syscall.SIGTERM)
			_ = command.Wait()
		}
	})
	line, err := bufio.NewReader(pipe).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "listening ") {
		_ = command.Wait()
		t.Fatalf("Decision observation service startup: %v %s", err, stderr.String())
	}
	return "http://" + strings.TrimSpace(strings.TrimPrefix(line, "listening "))
}

func scopedTestReadNode(t *testing.T, st *store.PostgresStore, id string) *domain.Node {
	t.Helper()
	ctx := context.Background()
	position, err := st.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := st.OpenTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	node, err := tx.GetNode(ctx, id, position)
	if err != nil {
		t.Fatalf("node %s unavailable: %v", id, err)
	}
	return node
}

func scopedTestMutationNodeIDs(t *testing.T, st *store.PostgresStore) []string {
	t.Helper()
	rows, err := st.DB().Query(`SELECT changes_json FROM operations ORDER BY seq ASC`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var changes []domain.Change
		if err := json.Unmarshal(raw, &changes); err != nil {
			t.Fatal(err)
		}
		if len(changes) == 0 {
			t.Fatalf("operation contained no changes: %s", raw)
		}
		nodeID, _ := changes[0].Payload["node_id"].(string)
		if nodeID == "" {
			t.Fatalf("operation did not identify a node: %s", raw)
		}
		ids = append(ids, nodeID)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return ids
}

func TestScopedObservationDecisionEnrollmentAndRevocationPostgreSQL(t *testing.T) {
	people, product, decisions := onboardingStore(t), onboardingStore(t), onboardingStore(t)
	dsn := func(st *store.PostgresStore) string {
		t.Helper()
		var schema string
		if err := st.DB().QueryRow("SELECT current_schema()").Scan(&schema); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(os.Getenv("GARDEN_TEST_DATABASE_URL"))
		if err != nil {
			t.Fatal(err)
		}
		query := u.Query()
		query.Set("search_path", schema)
		u.RawQuery = query.Encode()
		return u.String()
	}

	parent := t.TempDir()
	dir := filepath.Join(parent, "owner")
	if _, err := createKey(dir); err != nil {
		t.Fatal(err)
	}
	ownerKey, err := readKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	tenant, issuer, audience := ownerProfile(dir)
	if tenant == "" || issuer == "" || audience == "" {
		t.Fatal("owner profile unavailable")
	}
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	verifier := auth.Verifier{PublicKey: ownerKey.Public().(ed25519.PublicKey), Issuer: issuer, Audience: audience, Now: clock}
	founder := auth.Principal{Subject: "owner:local", Participant: "person:owner", Tenant: tenant, Issuer: issuer, Audience: audience, Scopes: []string{"garden.genesis", "people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	founderToken, err := auth.SignEd25519(founder, ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	founderContext, err := verifier.Authenticate(context.Background(), founderToken, "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foundation.EstablishLocalFoundation(founderContext, people, product, tenant, founder.Participant, "grant:owner-manager", clock); err != nil {
		t.Fatalf("local foundation: %v", err)
	}
	for _, managerID := range []string{"grant:product-manager", "grant:organisation-manager", "grant:decision-manager"} {
		target := strings.TrimSuffix(strings.TrimPrefix(managerID, "grant:"), "-manager")
		grant := governance.Grant{ID: managerID, Subject: founder.Participant, Permission: "manage", TargetLedger: target, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(24 * time.Hour)}
		if _, err := governance.CreateGrant(founderContext, people, tenant, grant, clock); err != nil {
			t.Fatalf("manager grant %s: %v", managerID, err)
		}
	}
	if err := foundation.EstablishDecision(founderContext, people, decisions, tenant, founder.Participant, "grant:decision-manager", clock); err != nil {
		t.Fatalf("Decision foundation: %v", err)
	}
	decisionAuthPolicyID := "policy:decision-participant-v1"
	decisionAuthPolicy := auth.AlgorithmPolicy{Version: decisionAuthPolicyID, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(24 * time.Hour), ParticipantAlgorithms: []string{auth.ParticipantAlgorithmEd25519}}
	if _, err := governance.ManageAuthenticationPolicy(founderContext, people, tenant, "grant:decision-manager", "decision", "issue", decisionAuthPolicyID, issuer, decisionAuthPolicy, clock); err != nil {
		t.Fatalf("Decision participant authentication policy: %v", err)
	}
	decisionService := kernel.NewServiceWithValidators(decisions, planner.NewPlanner(decisions, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil }, map[string]kernel.ValidateEffect{decisionledger.ValidatorID: decisionledger.Validator(tenant)})
	applyDecision := func(intents ...domain.Intent) {
		t.Helper()
		plan, err := decisionService.Plan(context.Background(), kernel.PlanRequest{ActorID: founder.Participant, Intents: intents})
		if err != nil {
			t.Fatalf("Decision fixture plan: %v", err)
		}
		if _, err := decisionService.Apply(context.Background(), kernel.ApplyRequest{ActorID: founder.Participant, PlanID: plan.ID, PlanHash: plan.Hash}); err != nil {
			t.Fatalf("Decision fixture apply: %v", err)
		}
	}
	applyDecision(
		domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "decision:exact-review", "title": "Exact review decision", "meta": map[string]interface{}{"ledger_id": "decision", "schema_version": "1.0.0", "resource_type": "resolution", "data": map[string]interface{}{"title": "Exact review decision", "summary": "Bounded exact-review decision", "rationale": "The evidence supports this bounded review", "outcome": "approved", "conditions": []string{"exact review"}, "provenance": map[string]interface{}{"private": "private provenance"}, "authorityReport": "private authority report", "unexpected": "do not disclose"}}}},
		domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "decision:exact-review-plan", "title": "Exact review plan", "meta": map[string]interface{}{"ledger_id": "decision", "schema_version": "1.0.0", "resource_type": "plan", "data": map[string]interface{}{"title": "Exact review plan", "summary": "Bounded plan", "planHash": strings.Repeat("a", 64), "operations": []map[string]interface{}{{"kind": "CreateNode"}}, "provenance": map[string]interface{}{}}}}},
		domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "evidence-ref:exact-review", "title": "Exact review evidence reference", "meta": map[string]interface{}{"kind": "decision-evidence-reference", "decision_id": "decision:exact-review", "content_ledger": "content", "evidence_id": "content:evidence:exact-review", "evidence_version": "v1", "decision_position": 0, "content_position": 0, "recorded_by": founder.Participant}}},
	)
	applyDecision(
		domain.Intent{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:decision-evidence", "from_node_id": "decision:exact-review", "to_node_id": "evidence-ref:exact-review", "type": "evidenced-by"}},
		domain.Intent{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:decision-implements", "from_node_id": "decision:exact-review", "to_node_id": "decision:exact-review-plan", "type": "implements"}},
	)

	fixtureTLS := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	fixtureCertificate := fixtureTLS.TLS.Certificates[0]
	fixtureTLS.Close()
	certPath, keyPath := filepath.Join(parent, "service.crt"), filepath.Join(parent, "service.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixtureCertificate.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(fixtureCertificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(fixtureCertificate.Certificate[0])
	pin := hex.EncodeToString(digest[:])

	bin := filepath.Join(parent, "garden-ledger")
	build := exec.Command("go", "build", "-o", bin, "./cmd/garden-ledger")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("service build: %v %s", err, out)
	}
	participantKeyBin := filepath.Join(parent, "garden-participant-key")
	buildParticipantKey := exec.Command("go", "build", "-o", participantKeyBin, "./cmd/garden-participant-key")
	buildParticipantKey.Dir = "../.."
	if out, err := buildParticipantKey.CombinedOutput(); err != nil {
		t.Fatalf("participant-key helper build: %v %s", err, out)
	}
	env := make([]string, 0, len(os.Environ())+15)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GARDEN_") {
			env = append(env, entry)
		}
	}
	env = append(env,
		"GARDEN_TARGET_DSN="+dsn(product),
		"GARDEN_PEOPLE_DSN="+dsn(people),
		"GARDEN_DECISION_DSN="+dsn(decisions),
		"GARDEN_ADMIN_PEOPLE_DSN="+dsn(people),
		"GARDEN_DECISION_OBSERVATION_ADMIN=1",
		"GARDEN_ORGANISATION_ADMIN=1",
		"GARDEN_OPERATIONAL_PROFILE=local-owner",
		"GARDEN_TLS_CERT_FILE="+certPath,
		"GARDEN_TLS_KEY_FILE="+keyPath,
		"GARDEN_TENANT="+tenant,
		"GARDEN_LEDGER_ID=product",
		"GARDEN_ISSUER="+issuer,
		"GARDEN_AUDIENCE="+audience,
		"GARDEN_AUTH_ED25519_PUBLIC_BASE64="+base64.StdEncoding.EncodeToString(verifier.PublicKey),
		"GARDEN_BIND=127.0.0.1:0",
	)
	command := exec.Command(bin)
	command.Env = env
	pipe, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if command.ProcessState == nil {
			_ = command.Process.Signal(syscall.SIGTERM)
			_ = command.Wait()
		}
	})
	line, err := bufio.NewReader(pipe).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "listening ") {
		_ = command.Wait()
		t.Fatalf("service startup: %v %s", err, stderr.String())
	}
	address := "https://" + strings.TrimSpace(strings.TrimPrefix(line, "listening "))
	decisionEnvironment := make([]string, 0, len(os.Environ())+12)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GARDEN_") {
			decisionEnvironment = append(decisionEnvironment, entry)
		}
	}
	decisionEnvironment = append(decisionEnvironment,
		"GARDEN_TARGET_DSN="+dsn(decisions),
		"GARDEN_PEOPLE_DSN="+dsn(people),
		"GARDEN_DECISION_DSN="+dsn(decisions),
		"GARDEN_DECISION_OBSERVATION=1",
		"GARDEN_CONNECTION_REQUIRED=1",
		"GARDEN_TENANT="+tenant,
		"GARDEN_LEDGER_ID=decision",
		"GARDEN_ISSUER="+issuer,
		"GARDEN_AUDIENCE="+audience,
		"GARDEN_AUTH_ED25519_PUBLIC_BASE64="+base64.StdEncoding.EncodeToString(verifier.PublicKey),
		"GARDEN_AUTH_POLICY_ID="+decisionAuthPolicyID,
		"GARDEN_BIND=127.0.0.1:0",
	)
	decisionAddress := startDecisionObservationService(t, bin, decisionEnvironment)

	participantKeyPath := filepath.Join(parent, "participant.key")
	initOutput, err := exec.Command(participantKeyBin, "init", participantKeyPath).CombinedOutput()
	if err != nil {
		t.Fatalf("participant key init: %v %s", err, initOutput)
	}
	participantPublic := ""
	for _, line := range strings.Split(string(initOutput), "\n") {
		if strings.HasPrefix(line, "Participant public key: ") {
			participantPublic = strings.TrimSpace(strings.TrimPrefix(line, "Participant public key: "))
		}
	}
	if participantPublic == "" {
		t.Fatalf("participant public key unavailable: %s", initOutput)
	}
	request := scopedObservationParticipantRequest{
		Attempt:              scopedTestAttempt,
		Participant:          "software:exact-review-reader",
		Title:                "Exact review reader",
		ParticipantPublicKey: participantPublic,
		ProductRoot:          "product:reviewed",
		ProductContains:      true,
		OrganisationEntity:   "organisation:reviewed-entity",
		Purpose:              "exact-review-observation",
		ProductManager:       "grant:product-manager",
		OrganisationManager:  "grant:organisation-manager",
		DecisionID:           "decision:exact-review",
		DecisionPurpose:      "exact-review-decision-observation",
		DecisionManager:      "grant:decision-manager",
		Days:                 7,
	}
	request, participantKey, err := validateScopedObservationParticipantRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	state, err := setupScopedObservationParticipant(context.Background(), dir, address, certPath, pin, request, ownerKey, now)
	if err != nil {
		journal, _ := loadNamedSetup(dir, "scoped-observation-"+request.Attempt+".json")
		exited := command.ProcessState != nil
		summary := make([]string, 0, len(journal.Steps))
		for _, step := range journal.Steps {
			summary = append(summary, fmt.Sprintf("%s attempted=%v confirmed=%v", step.ID, step.Attempted, step.Confirmed))
		}
		t.Fatalf("Decision enrolment: %v service_exited=%v stderr=%s steps=%v", err, exited, stderr.String(), summary)
	}
	if len(state.Steps) != 10 {
		t.Fatalf("unexpected enrolment step count: %d", len(state.Steps))
	}
	for index, step := range state.Steps {
		if !step.Confirmed {
			t.Fatalf("enrolment step %d was not confirmed", index)
		}
	}

	productGrant, organisationGrant, productConnection, organisationConnection, productCredential, organisationCredential := scopedObservationParticipantIDs(request.Attempt)
	decisionGrant, decisionConnection, decisionCredential := scopedObservationDecisionParticipantIDs(request.Attempt)
	for _, id := range []string{productGrant, organisationGrant, decisionGrant, productConnection, organisationConnection, decisionConnection, productCredential, organisationCredential, decisionCredential} {
		node := scopedTestReadNode(t, people, id)
		if node == nil || node.Meta["status"] != "active" {
			t.Fatalf("enrolled node %s is not active: %+v", id, node)
		}
	}
	participantNode := scopedTestReadNode(t, people, request.Participant)
	if participantNode == nil || participantNode.Meta["kind"] != "participant" || participantNode.Meta["status"] != "active" || participantNode.Meta["granting_authority"] != request.ProductManager {
		t.Fatalf("unexpected participant node: %+v", participantNode)
	}

	decisionGrantNode := scopedTestReadNode(t, people, decisionGrant)
	if decisionGrantNode == nil || decisionGrantNode.Meta["kind"] != "authority-grant" || decisionGrantNode.Meta["status"] != "active" || decisionGrantNode.Meta["permission"] != "observe-decision" || decisionGrantNode.Meta["target_ledger"] != "decision" || decisionGrantNode.Meta["target_resource"] != request.DecisionID || decisionGrantNode.Meta["purpose"] != request.DecisionPurpose || decisionGrantNode.Meta["policy_version"] != governance.DecisionObservationPolicyVersion || decisionGrantNode.Meta["subject"] != request.Participant {
		t.Fatalf("unexpected Decision grant metadata: %+v", decisionGrantNode.Meta)
	}
	for _, field := range []string{"allowed_resources", "allowed_increments", "description_edits"} {
		if _, present := decisionGrantNode.Meta[field]; present {
			t.Fatalf("Decision grant metadata unexpectedly contains %s: %+v", field, decisionGrantNode.Meta)
		}
	}
	decisionConnectionNode := scopedTestReadNode(t, people, decisionConnection)
	if decisionConnectionNode == nil || decisionConnectionNode.Meta["kind"] != "trusted-connection" || decisionConnectionNode.Meta["status"] != "active" || decisionConnectionNode.Meta["tenant"] != tenant || decisionConnectionNode.Meta["participant"] != request.Participant || decisionConnectionNode.Meta["target_ledger"] != "decision" || decisionConnectionNode.Meta["purpose"] != request.DecisionPurpose || decisionConnectionNode.Meta["management_authority"] != request.DecisionManager || !reflect.DeepEqual(decisionConnectionNode.Meta["actions"], []interface{}{"read"}) {
		t.Fatalf("unexpected Decision connection metadata: %+v", decisionConnectionNode.Meta)
	}
	decisionCredentialNode := scopedTestReadNode(t, people, decisionCredential)
	if decisionCredentialNode == nil || decisionCredentialNode.Meta["kind"] != "participant-credential" || decisionCredentialNode.Meta["status"] != "active" || decisionCredentialNode.Meta["tenant"] != tenant || decisionCredentialNode.Meta["target_ledger"] != "decision" || decisionCredentialNode.Meta["participant"] != request.Participant || decisionCredentialNode.Meta["subject"] != request.Participant || decisionCredentialNode.Meta["issuer"] != issuer || decisionCredentialNode.Meta["audience"] != audience || !reflect.DeepEqual(decisionCredentialNode.Meta["allowed_scopes"], []interface{}{"ledger.observe-decision:decision"}) || decisionCredentialNode.Meta["participant_public_key"] != request.ParticipantPublicKey || decisionCredentialNode.Meta["participant_key_algorithm"] != participantKey.Algorithm || decisionCredentialNode.Meta["participant_key_fingerprint"] != participantKey.Fingerprint {
		t.Fatalf("unexpected Decision credential metadata: %+v", decisionCredentialNode.Meta)
	}

	beforeEnrollmentReconcile := len(scopedTestMutationNodeIDs(t, people))
	enrollmentName := "scoped-observation-" + request.Attempt + ".json"
	interrupted, err := loadNamedSetup(dir, enrollmentName)
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{3, 6, 9} {
		interrupted.Steps[index].Attempted = true
		interrupted.Steps[index].Confirmed = false
		interrupted.Steps[index].EvidenceKind = ""
		interrupted.Steps[index].Evidence = nil
	}
	if err = saveNamedSetup(dir, enrollmentName, interrupted, false); err != nil {
		t.Fatal(err)
	}
	state, err = setupScopedObservationParticipant(context.Background(), dir, address, certPath, pin, request, ownerKey, now)
	if err != nil {
		t.Fatalf("Decision enrolment reconciliation: %v", err)
	}
	if len(scopedTestMutationNodeIDs(t, people)) != beforeEnrollmentReconcile {
		t.Fatal("Decision enrolment reconciliation dispatched additional effects")
	}
	wantEvidence := map[int]string{3: "authority-read", 6: "authority-history", 9: "authority-read"}
	for index, kind := range wantEvidence {
		step := state.Steps[index]
		if !step.Confirmed || step.EvidenceKind != kind {
			t.Fatalf("Decision enrolment step %d not reconciled through %s: %+v", index, kind, step)
		}
	}

	bindingData, err := os.ReadFile(filepath.Join(dir, "scoped-observation-binding-"+request.Attempt+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var binding scopedObservationBinding
	if err := json.Unmarshal(bindingData, &binding); err != nil {
		t.Fatal(err)
	}
	if want := scopedObservationBindingFor(state, request, participantKey, tenant, issuer, audience); !reflect.DeepEqual(binding, want) {
		t.Fatalf("Decision binding mismatch: got %+v want %+v", binding, want)
	}

	authorityAt := now.Add(time.Second)
	resolved, err := governance.ResolveDecisionObservationGrant(context.Background(), people, decisionGrant, request.Participant, request.DecisionID, request.DecisionPurpose, authorityAt)
	if err != nil || resolved.ID != decisionGrant || resolved.Permission != "observe-decision" || resolved.TargetLedger != "decision" || resolved.TargetResource != request.DecisionID || resolved.Purpose != request.DecisionPurpose || resolved.PolicyVersion != governance.DecisionObservationPolicyVersion {
		t.Fatalf("Decision observation grant did not resolve: %+v %v", resolved, err)
	}
	if _, err := governance.ResolveDecisionObservationGrant(context.Background(), people, decisionGrant, request.Participant, "decision:other", request.DecisionPurpose, authorityAt); !errors.Is(err, governance.ErrDecisionObservationDenied) {
		t.Fatalf("other Decision resource was not denied: %v", err)
	}
	if _, err := governance.ResolveDecisionObservationGrant(context.Background(), people, decisionGrant, request.Participant, request.DecisionID, "other-purpose", authorityAt); !errors.Is(err, governance.ErrDecisionObservationDenied) {
		t.Fatalf("other Decision purpose was not denied: %v", err)
	}

	participantPrincipal := auth.Principal{Tenant: tenant, Participant: request.Participant}
	if _, err := governance.CheckConnection(context.Background(), people, participantPrincipal, decisionConnection, "decision", request.DecisionPurpose, "read", authorityAt); err != nil {
		t.Fatalf("Decision read connection was not accepted: %v", err)
	}
	if _, err := governance.CheckConnection(context.Background(), people, participantPrincipal, decisionConnection, "decision", request.DecisionPurpose, "apply", authorityAt); !errors.Is(err, governance.ErrConnectionDenied) {
		t.Fatalf("Decision apply connection was not denied: %v", err)
	}
	if _, err := governance.CheckConnection(context.Background(), people, participantPrincipal, decisionConnection, "product", request.DecisionPurpose, "read", authorityAt); !errors.Is(err, governance.ErrConnectionDenied) {
		t.Fatalf("Decision connection to Product was not denied: %v", err)
	}

	credentialPrincipal := auth.Principal{CredentialID: decisionCredential, Subject: request.Participant, Participant: request.Participant, Tenant: tenant, Issuer: issuer, Audience: audience, Scopes: []string{"ledger.observe-decision:decision"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(), KeyAlgorithm: participantKey.Algorithm, KeyFingerprint: participantKey.Fingerprint}
	if err := governance.CheckCredential(context.Background(), people, credentialPrincipal, "decision", authorityAt); err != nil {
		t.Fatalf("Decision credential was not accepted: %v", err)
	}
	credentialPrincipal.Scopes = []string{"ledger.observe:decision"}
	if err := governance.CheckCredential(context.Background(), people, credentialPrincipal, "decision", authorityAt); err == nil {
		t.Fatal("broader Decision credential scope was accepted")
	}
	credentialPrincipal.Scopes = []string{"ledger.observe-decision:decision"}
	participantCLI, err := filepath.Abs("../../components/registry/dist/domains/product/cli.js")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(participantCLI); err != nil {
		t.Fatalf("build Registry before integration test: %v", err)
	}
	participantState := filepath.Join(parent, "participant-state")
	if err := os.Mkdir(participantState, 0700); err != nil {
		t.Fatal(err)
	}
	participantEnvironment := make([]string, 0, len(os.Environ())+8)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GARDEN_") {
			participantEnvironment = append(participantEnvironment, entry)
		}
	}
	participantEnvironment = append(participantEnvironment,
		"GARDEN_PARTICIPANT_BINDING="+filepath.Join(dir, "scoped-observation-binding-"+request.Attempt+".json"),
		"GARDEN_PARTICIPANT_KEY="+participantKeyPath,
		"GARDEN_PARTICIPANT_PROOF_COMMAND="+participantKeyBin,
		"GARDEN_TENANT="+tenant,
		"GARDEN_PARTICIPANT_STATE_DIR="+participantState,
		"GARDEN_DECISION_API="+decisionAddress,
	)
	type participantDecisionObservation struct {
		State string `json:"state"`
		Value *struct {
			Tenant      string `json:"tenant"`
			Ledger      string `json:"ledger"`
			Participant string `json:"participant"`
			Position    int64  `json:"position"`
			Decision    struct {
				ID         string                 `json:"id"`
				Name       string                 `json:"name"`
				Type       string                 `json:"type"`
				Attributes map[string]interface{} `json:"attributes"`
			} `json:"decision"`
			Relationships []struct {
				LinkID     string `json:"link_id"`
				Type       string `json:"type"`
				FromNodeID string `json:"from_node_id"`
				ToNodeID   string `json:"to_node_id"`
				Direction  string `json:"direction"`
			} `json:"relationships"`
			Evidence []struct {
				ID               string `json:"id"`
				Title            string `json:"title"`
				DecisionID       string `json:"decision_id"`
				DecisionPosition int64  `json:"decision_position"`
				ContentLedger    string `json:"content_ledger"`
				EvidenceID       string `json:"evidence_id"`
				EvidenceVersion  string `json:"evidence_version"`
				ContentPosition  int64  `json:"content_position"`
				RecordedBy       string `json:"recorded_by"`
			} `json:"evidence"`
			Complete   bool `json:"complete"`
			Disclosure struct {
				AuthorityLedger string `json:"authority_ledger"`
				Grant           string `json:"grant"`
				Policy          string `json:"policy"`
				Purpose         string `json:"purpose"`
				InitialPosition int64  `json:"initial_position"`
				FinalPosition   int64  `json:"final_position"`
			} `json:"disclosure"`
		} `json:"value"`
	}
	runParticipantObservation := func(args ...string) (participantDecisionObservation, []byte) {
		t.Helper()
		commandArgs := append([]string{participantCLI, "observe-decision"}, args...)
		observation := exec.Command("node", commandArgs...)
		observation.Env = participantEnvironment
		var stdout, stderr bytes.Buffer
		observation.Stdout, observation.Stderr = &stdout, &stderr
		if err := observation.Run(); err != nil {
			t.Fatalf("participant Decision observation %v: %v stdout=%s stderr=%s", args, err, stdout.String(), stderr.String())
		}
		raw := append([]byte(nil), stdout.Bytes()...)
		var result participantDecisionObservation
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatalf("participant Decision observation output: %v %s", err, raw)
		}
		return result, raw
	}
	decisionOperationCount := func() int {
		t.Helper()
		var count int
		if err := decisions.DB().QueryRow(`SELECT count(*) FROM operations`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	beforeDecisionOperations := decisionOperationCount()
	observed, observedRaw := runParticipantObservation()
	if observed.State != "fresh" || observed.Value == nil {
		t.Fatalf("participant Decision observation did not return fresh context: %s", observedRaw)
	}
	value := observed.Value
	if value.Tenant != tenant || value.Ledger != "decision" || value.Participant != request.Participant || value.Position <= 0 || value.Decision.ID != request.DecisionID || value.Decision.Type != "resolution" || value.Decision.Attributes["rationale"] != "The evidence supports this bounded review" || value.Decision.Attributes["outcome"] != "approved" || value.Decision.Attributes["summary"] != "Bounded exact-review decision" || !value.Complete {
		t.Fatalf("unexpected participant Decision disclosure: %+v", value)
	}
	if _, present := value.Decision.Attributes["authorityReport"]; present {
		t.Fatalf("Decision authority report was disclosed: %+v", value.Decision.Attributes)
	}
	for _, private := range []string{"private provenance", "private authority report", "do not disclose", "content_base64"} {
		if strings.Contains(string(observedRaw), private) {
			t.Fatalf("participant Decision observation disclosed %q: %s", private, observedRaw)
		}
	}
	if len(value.Relationships) != 2 {
		t.Fatalf("unexpected Decision relationships: %+v", value.Relationships)
	}
	relationships := map[string]string{}
	for _, relationship := range value.Relationships {
		relationships[relationship.LinkID] = relationship.Type + ":" + relationship.Direction + ":" + relationship.FromNodeID + "->" + relationship.ToNodeID
	}
	if relationships["link:decision-evidence"] != "evidenced-by:outgoing:decision:exact-review->evidence-ref:exact-review" || relationships["link:decision-implements"] != "implements:outgoing:decision:exact-review->decision:exact-review-plan" {
		t.Fatalf("unexpected Decision relationship provenance: %+v", relationships)
	}
	if len(value.Evidence) != 1 || value.Evidence[0].ID != "evidence-ref:exact-review" || value.Evidence[0].DecisionID != request.DecisionID || value.Evidence[0].ContentLedger != "content" || value.Evidence[0].EvidenceID != "content:evidence:exact-review" || value.Evidence[0].EvidenceVersion != "v1" || value.Evidence[0].RecordedBy != founder.Participant {
		t.Fatalf("unexpected Decision evidence reference: %+v", value.Evidence)
	}
	if value.Disclosure.AuthorityLedger != "people" || value.Disclosure.Grant != decisionGrant || value.Disclosure.Policy != governance.DecisionObservationPolicyVersion || value.Disclosure.Purpose != request.DecisionPurpose || value.Disclosure.FinalPosition < value.Disclosure.InitialPosition || value.Disclosure.InitialPosition < 0 {
		t.Fatalf("unexpected Decision disclosure provenance: %+v", value.Disclosure)
	}
	restricted, restrictedRaw := runParticipantObservation("decision:other")
	if restricted.State != "restricted" || restricted.Value != nil {
		t.Fatalf("Decision outside the exact resource was not restricted: %s", restrictedRaw)
	}
	if got := decisionOperationCount(); got != beforeDecisionOperations {
		t.Fatalf("participant Decision observation changed durable Decision history: got %d want %d", got, beforeDecisionOperations)
	}

	beforeOperations := len(scopedTestMutationNodeIDs(t, people))
	revocationRequest := scopedObservationRevocationRequest{Attempt: request.Attempt, Participant: request.Participant}
	if err := revokeScopedObservationParticipant(context.Background(), dir, address, certPath, pin, revocationRequest, ownerKey, now); err != nil {
		t.Fatalf("Decision revocation: %v", err)
	}
	revocation, err := loadNamedSetup(dir, "scoped-observation-revocation-"+request.Attempt+".json")
	if err != nil {
		t.Fatal(err)
	}
	if len(revocation.Steps) != 10 {
		t.Fatalf("unexpected revocation step count: %d", len(revocation.Steps))
	}
	for index, step := range revocation.Steps {
		if !step.Confirmed {
			t.Fatalf("revocation step %d was not confirmed", index)
		}
	}
	mutationIDs := scopedTestMutationNodeIDs(t, people)
	if len(mutationIDs) != beforeOperations+10 {
		t.Fatalf("unexpected revocation operation count: got %d want %d", len(mutationIDs), beforeOperations+10)
	}
	wantRevocationOrder := []string{
		productCredential, organisationCredential, decisionCredential,
		productConnection, organisationConnection, decisionConnection,
		productGrant, organisationGrant, decisionGrant,
		request.Participant,
	}
	if got := mutationIDs[beforeOperations:]; !reflect.DeepEqual(got, wantRevocationOrder) {
		t.Fatalf("unexpected Decision revocation order: got %v want %v", got, wantRevocationOrder)
	}
	for _, id := range wantRevocationOrder {
		node := scopedTestReadNode(t, people, id)
		if node == nil || node.Meta["status"] != "revoked" {
			t.Fatalf("node %s not revoked: %+v", id, node)
		}
	}
	beforeRevocationReconcile := len(scopedTestMutationNodeIDs(t, people))
	revocationName := "scoped-observation-revocation-" + request.Attempt + ".json"
	interruptedRevocation, err := loadNamedSetup(dir, revocationName)
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{2, 5, 8} {
		interruptedRevocation.Steps[index].Attempted = true
		interruptedRevocation.Steps[index].Confirmed = false
		interruptedRevocation.Steps[index].EvidenceKind = ""
		interruptedRevocation.Steps[index].Evidence = nil
	}
	if err = saveNamedSetup(dir, revocationName, interruptedRevocation, false); err != nil {
		t.Fatal(err)
	}
	if err = revokeScopedObservationParticipant(context.Background(), dir, address, certPath, pin, revocationRequest, ownerKey, now); err != nil {
		t.Fatalf("Decision revocation reconciliation: %v", err)
	}
	if len(scopedTestMutationNodeIDs(t, people)) != beforeRevocationReconcile {
		t.Fatal("Decision revocation reconciliation dispatched additional effects")
	}
	revocation, err = loadNamedSetup(dir, revocationName)
	if err != nil {
		t.Fatal(err)
	}
	wantRevocationEvidence := map[int]string{2: "authority-read", 5: "authority-history", 8: "authority-read"}
	for index, kind := range wantRevocationEvidence {
		step := revocation.Steps[index]
		if !step.Confirmed || step.EvidenceKind != kind {
			t.Fatalf("Decision revocation step %d not reconciled through %s: %+v", index, kind, step)
		}
	}
	revokedGrantNode := scopedTestReadNode(t, people, decisionGrant)
	revokedAtRaw, ok := revokedGrantNode.Meta["revoked_at"].(string)
	if !ok {
		t.Fatalf("Decision grant revoked_at missing: %+v", revokedGrantNode.Meta)
	}
	revokedAt, err := time.Parse(time.RFC3339Nano, revokedAtRaw)
	if err != nil {
		t.Fatalf("parse Decision grant revoked_at: %v", err)
	}
	afterRevocation := revokedAt.Add(time.Second)
	if _, err := governance.ResolveDecisionObservationGrant(context.Background(), people, decisionGrant, request.Participant, request.DecisionID, request.DecisionPurpose, afterRevocation); !errors.Is(err, governance.ErrDecisionObservationDenied) {
		t.Fatalf("revoked Decision grant was not denied: %v", err)
	}
	if _, err := governance.CheckConnection(context.Background(), people, participantPrincipal, decisionConnection, "decision", request.DecisionPurpose, "read", afterRevocation); !errors.Is(err, governance.ErrConnectionDenied) {
		t.Fatalf("revoked Decision connection was not denied: %v", err)
	}
	if err := governance.CheckCredential(context.Background(), people, credentialPrincipal, "decision", afterRevocation); err == nil {
		t.Fatal("revoked Decision credential was accepted")
	}
	if _, err := setupScopedObservationParticipant(context.Background(), dir, address, certPath, pin, request, ownerKey, now); err == nil || !strings.Contains(err.Error(), "re-enrolment") {
		t.Fatalf("revoked Decision attempt re-enrolled: %v", err)
	}
	if got := len(scopedTestMutationNodeIDs(t, people)); got != beforeOperations+10 {
		t.Fatalf("re-enrolment refusal changed operations: %d", got)
	}
	revoked, revokedRaw := runParticipantObservation()
	if revoked.State != "unauthenticated" || revoked.Value != nil {
		t.Fatalf("revoked participant Decision observation was not unauthenticated: %s", revokedRaw)
	}
	if got := decisionOperationCount(); got != beforeDecisionOperations {
		t.Fatalf("revoked participant Decision observation changed durable Decision history: got %d want %d", got, beforeDecisionOperations)
	}
}
