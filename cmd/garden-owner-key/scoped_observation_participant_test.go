package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
)

const (
	scopedTestTenant  = "garden.synthetic"
	scopedTestAttempt = "0123456789abcdef01234567"
)

func scopedTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

func scopedTestRequest(t *testing.T) (scopedObservationParticipantRequest, auth.ParticipantKey) {
	t.Helper()
	participantPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request := scopedObservationParticipantRequest{
		Attempt:              scopedTestAttempt,
		Participant:          "software:exact-review-reader",
		Title:                "Exact review reader",
		ParticipantPublicKey: base64.StdEncoding.EncodeToString(participantPublic),
		ProductRoot:          "product:reviewed",
		ProductContains:      true,
		OrganisationEntity:   "organisation:reviewed-entity",
		Purpose:              "exact-review-observation",
		ProductManager:       "grant:product-manager",
		OrganisationManager:  "grant:organisation-manager",
		Days:                 7,
	}
	validated, key, err := validateScopedObservationParticipantRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	return validated, key
}

func scopedTestDecisionRequest(t *testing.T) (scopedObservationParticipantRequest, auth.ParticipantKey) {
	t.Helper()
	request, _ := scopedTestRequest(t)
	request.DecisionID = "decision:exact-review"
	request.DecisionPurpose = "exact-review-decision-observation"
	request.DecisionManager = "grant:decision-manager"
	validated, key, err := validateScopedObservationParticipantRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	return validated, key
}

func scopedTestPayload(t *testing.T, step setupStep) map[string]interface{} {
	t.Helper()
	var payload map[string]interface{}
	if err := json.Unmarshal(step.Payload, &payload); err != nil {
		t.Fatalf("step payload unavailable: %v", err)
	}
	return payload
}

func scopedTestObject(t *testing.T, value interface{}, name string) map[string]interface{} {
	t.Helper()
	object, ok := value.(map[string]interface{})
	if !ok {
		t.Fatalf("%s object unavailable", name)
	}
	return object
}

func TestScopedObservationParticipantPlanIsExactAndIndependent(t *testing.T) {
	request, key := scopedTestRequest(t)
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	from, until := now.Add(-time.Minute).UTC(), now.Add(7*24*time.Hour).UTC()
	state := planScopedObservationEnrollment(request, key, scopedTestTenant, "local-synthetic-issuer", "garden-local-synthetic", "https://127.0.0.1:4443", "fingerprint", from, until)
	productGrant, organisationGrant, productConnection, organisationConnection, productCredential, organisationCredential := scopedObservationParticipantIDs(request.Attempt)
	wantIDs := []string{request.Participant, productGrant, organisationGrant, productConnection, organisationConnection, productCredential, organisationCredential}
	if len(state.Steps) != len(wantIDs) {
		t.Fatalf("unexpected scoped observation step count: %d", len(state.Steps))
	}
	for index, wantID := range wantIDs {
		if state.Steps[index].ID != wantID {
			t.Fatalf("step %d id = %q, want %q", index, state.Steps[index].ID, wantID)
		}
	}
	if state.CredentialID != productCredential || state.TokenFile != "scoped-observation-binding-"+request.Attempt+".json" || state.Expires != until.Unix() {
		t.Fatalf("unexpected scoped observation state: %+v", state)
	}

	participantStep := state.Steps[0]
	participantPayload := scopedTestPayload(t, participantStep)
	participant := scopedTestObject(t, participantPayload["participant"], "participant")
	if participantStep.Endpoint != "/v1/administration/participants" || participantStep.ManagerGrant != request.ProductManager || participantPayload["action"] != "create" || participantPayload["target_ledger"] != "product" || participantPayload["manager_grant"] != request.ProductManager || participant["id"] != request.Participant || participant["title"] != request.Title {
		t.Fatalf("unexpected participant step: %+v %+v", participantStep, participantPayload)
	}

	productGrantStep := state.Steps[1]
	productGrantPayload := scopedTestPayload(t, productGrantStep)
	productGrantBody := scopedTestObject(t, productGrantPayload["grant"], "Product grant")
	if productGrantStep.Endpoint != "/v1/administration/grants" || productGrantStep.ManagerGrant != request.ProductManager || productGrantPayload["manager_grant"] != request.ProductManager || productGrantPayload["action"] != "create" {
		t.Fatalf("unexpected Product grant step: %+v", productGrantStep)
	}
	if productGrantBody["subject"] != request.Participant || productGrantBody["permission"] != "observe-product" || productGrantBody["target_ledger"] != "product" || productGrantBody["target_resource"] != request.ProductRoot || productGrantBody["purpose"] != request.Purpose || productGrantBody["policy_version"] != governance.ProductSubtreeObservationPolicyVersion || !reflect.DeepEqual(productGrantBody["allowed_resources"], []interface{}{request.ProductRoot}) || !reflect.DeepEqual(productGrantBody["allowed_increments"], []interface{}{"contains"}) {
		t.Fatalf("unexpected Product grant scope: %+v", productGrantBody)
	}
	if productGrantStep.Expected["status"] != "active" || productGrantStep.Expected["policy_version"] != governance.ProductSubtreeObservationPolicyVersion || !reflect.DeepEqual(productGrantStep.Expected["allowed_increments"], []interface{}{"contains"}) {
		t.Fatalf("unexpected Product grant expectation: %+v", productGrantStep.Expected)
	}

	organisationGrantStep := state.Steps[2]
	organisationGrantPayload := scopedTestPayload(t, organisationGrantStep)
	organisationGrantBody := scopedTestObject(t, organisationGrantPayload["grant"], "Organisation grant")
	if organisationGrantStep.Endpoint != "/v1/administration/grants" || organisationGrantStep.ManagerGrant != request.OrganisationManager || organisationGrantPayload["manager_grant"] != request.OrganisationManager || organisationGrantPayload["action"] != "create" {
		t.Fatalf("unexpected Organisation grant step: %+v", organisationGrantStep)
	}
	if organisationGrantBody["subject"] != request.Participant || organisationGrantBody["permission"] != "observe-entity" || organisationGrantBody["target_ledger"] != "organisation" || organisationGrantBody["target_resource"] != request.OrganisationEntity || organisationGrantBody["purpose"] != request.Purpose || organisationGrantBody["policy_version"] != governance.OrganisationEntityObservationPolicyVersion {
		t.Fatalf("unexpected Organisation grant scope: %+v", organisationGrantBody)
	}
	if _, present := organisationGrantBody["allowed_resources"]; present {
		t.Fatalf("Organisation grant contains broader resources: %+v", organisationGrantBody)
	}
	if _, present := organisationGrantBody["allowed_increments"]; present {
		t.Fatalf("Organisation grant contains traversal authority: %+v", organisationGrantBody)
	}

	for _, check := range []struct {
		step                setupStep
		id, ledger, manager string
	}{
		{state.Steps[3], productConnection, "product", request.ProductManager},
		{state.Steps[4], organisationConnection, "organisation", request.OrganisationManager},
	} {
		payload := scopedTestPayload(t, check.step)
		connection := scopedTestObject(t, payload["connection"], "connection")
		if check.step.Endpoint != "/v1/administration/connections" || check.step.ManagerGrant != check.manager || payload["manager_grant"] != check.manager || payload["action"] != "issue" || connection["id"] != check.id || connection["participant"] != request.Participant || connection["target_ledger"] != check.ledger || connection["purpose"] != request.Purpose || !reflect.DeepEqual(connection["actions"], []interface{}{"read"}) {
			t.Fatalf("unexpected connection step %s: %+v %+v", check.id, check.step, payload)
		}
		if !setupConnectionChangesValid(check.step.Changes) || check.step.Changes[0].Meta["management_authority"] != check.manager || !reflect.DeepEqual(check.step.Changes[0].Meta["actions"], []interface{}{"read"}) {
			t.Fatalf("unexpected connection changes %s: %+v", check.id, check.step.Changes)
		}
	}

	for _, check := range []struct {
		step                       setupStep
		id, ledger, manager, scope string
	}{
		{state.Steps[5], productCredential, "product", request.ProductManager, "ledger.observe-product:product"},
		{state.Steps[6], organisationCredential, "organisation", request.OrganisationManager, "ledger.observe-entity:organisation"},
	} {
		payload := scopedTestPayload(t, check.step)
		credential := scopedTestObject(t, payload["credential"], "credential")
		if check.step.Endpoint != "/v1/administration/credentials" || check.step.ManagerGrant != check.manager || payload["manager_grant"] != check.manager || payload["target_ledger"] != check.ledger || payload["action"] != "issue" || credential["id"] != check.id || credential["subject"] != request.Participant || credential["participant"] != request.Participant || credential["issuer"] != "local-synthetic-issuer" || credential["audience"] != "garden-local-synthetic" || !reflect.DeepEqual(credential["scopes"], []interface{}{check.scope}) {
			t.Fatalf("unexpected credential step %s: %+v %+v", check.id, check.step, payload)
		}
		if credential["participant_public_key"] != request.ParticipantPublicKey || credential["participant_key_algorithm"] != key.Algorithm || credential["participant_key_fingerprint"] != key.Fingerprint {
			t.Fatalf("unexpected credential key binding %s: %+v", check.id, credential)
		}
	}

	binding := scopedObservationBindingFor(state, request, key, scopedTestTenant, "local-synthetic-issuer", "garden-local-synthetic")
	if binding.Version != scopedObservationBindingVersion || binding.Tenant != scopedTestTenant || binding.Participant != request.Participant || binding.Subject != request.Participant || binding.Product.CredentialID != productCredential || binding.Product.ConnectionID != productConnection || binding.Product.GrantID != productGrant || binding.Product.TargetResource != request.ProductRoot || !reflect.DeepEqual(binding.Product.Scopes, []string{"ledger.observe-product:product"}) || !reflect.DeepEqual(binding.Product.AllowedResources, []string{request.ProductRoot}) || !reflect.DeepEqual(binding.Product.AllowedIncrements, []string{"contains"}) {
		t.Fatalf("unexpected Product binding: %+v", binding.Product)
	}
	if binding.Organisation.CredentialID != organisationCredential || binding.Organisation.ConnectionID != organisationConnection || binding.Organisation.GrantID != organisationGrant || binding.Organisation.TargetResource != request.OrganisationEntity || !reflect.DeepEqual(binding.Organisation.Scopes, []string{"ledger.observe-entity:organisation"}) || binding.Organisation.AllowedResources != nil || binding.Organisation.AllowedIncrements != nil {
		t.Fatalf("unexpected Organisation binding: %+v", binding.Organisation)
	}

	dir := filepath.Join(t.TempDir(), "owner")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveNamedSetup(dir, "scoped-test-plan.json", state, true); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadNamedSetup(dir, "scoped-test-plan.json")
	if err != nil {
		t.Fatal(err)
	}
	if !setupStatePlanMatches(loaded, state) {
		t.Fatal("persisted scoped observation plan no longer matches")
	}

	withoutContains := request
	withoutContains.ProductContains = false
	withoutContainsState := planScopedObservationEnrollment(withoutContains, key, scopedTestTenant, "local-synthetic-issuer", "garden-local-synthetic", "https://127.0.0.1:4443", "fingerprint", from, until)
	withoutContainsGrant := scopedTestObject(t, scopedTestPayload(t, withoutContainsState.Steps[1])["grant"], "Product grant")
	if !reflect.DeepEqual(withoutContainsGrant["allowed_increments"], []interface{}{}) {
		t.Fatalf("Product traversal unexpectedly enabled: %+v", withoutContainsGrant)
	}
	withoutContainsBinding := scopedObservationBindingFor(withoutContainsState, withoutContains, key, scopedTestTenant, "local-synthetic-issuer", "garden-local-synthetic")
	if len(withoutContainsBinding.Product.AllowedIncrements) != 0 {
		t.Fatalf("binding unexpectedly permits Product traversal: %+v", withoutContainsBinding.Product)
	}

	sameManager := request
	sameManager.OrganisationManager = sameManager.ProductManager
	if _, _, err := validateScopedObservationParticipantRequest(sameManager); err == nil {
		t.Fatal("shared Product and Organisation manager accepted")
	}
}

func TestScopedObservationDecisionPlanIsExactAndIndependent(t *testing.T) {
	request, key := scopedTestDecisionRequest(t)
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	from, until := now.Add(-time.Minute).UTC(), now.Add(7*24*time.Hour).UTC()
	state := planScopedObservationEnrollment(request, key, scopedTestTenant, "local-synthetic-issuer", "garden-local-synthetic", "https://127.0.0.1:4443", "fingerprint", from, until)
	productGrant, organisationGrant, productConnection, organisationConnection, productCredential, organisationCredential := scopedObservationParticipantIDs(request.Attempt)
	decisionGrant, decisionConnection, decisionCredential := scopedObservationDecisionParticipantIDs(request.Attempt)
	wantIDs := []string{
		request.Participant,
		productGrant, organisationGrant, decisionGrant,
		productConnection, organisationConnection, decisionConnection,
		productCredential, organisationCredential, decisionCredential,
	}
	if len(state.Steps) != len(wantIDs) {
		t.Fatalf("unexpected Decision-enabled step count: %d", len(state.Steps))
	}
	for index, wantID := range wantIDs {
		if state.Steps[index].ID != wantID {
			t.Fatalf("step %d id = %q, want %q", index, state.Steps[index].ID, wantID)
		}
	}

	decisionGrantStep := state.Steps[3]
	decisionGrantPayload := scopedTestPayload(t, decisionGrantStep)
	decisionGrantBody := scopedTestObject(t, decisionGrantPayload["grant"], "Decision grant")
	if decisionGrantStep.Endpoint != "/v1/administration/grants" || decisionGrantStep.ManagerGrant != request.DecisionManager || decisionGrantPayload["manager_grant"] != request.DecisionManager || decisionGrantPayload["action"] != "create" {
		t.Fatalf("unexpected Decision grant step: %+v", decisionGrantStep)
	}
	if decisionGrantBody["subject"] != request.Participant || decisionGrantBody["permission"] != "observe-decision" || decisionGrantBody["target_ledger"] != "decision" || decisionGrantBody["target_resource"] != request.DecisionID || decisionGrantBody["purpose"] != request.DecisionPurpose || decisionGrantBody["policy_version"] != governance.DecisionObservationPolicyVersion {
		t.Fatalf("unexpected Decision grant scope: %+v", decisionGrantBody)
	}
	if decisionGrantStep.Expected["kind"] != "authority-grant" || decisionGrantStep.Expected["subject"] != request.Participant || decisionGrantStep.Expected["permission"] != "observe-decision" || decisionGrantStep.Expected["target_ledger"] != "decision" || decisionGrantStep.Expected["target_resource"] != request.DecisionID || decisionGrantStep.Expected["purpose"] != request.DecisionPurpose || decisionGrantStep.Expected["policy_version"] != governance.DecisionObservationPolicyVersion || decisionGrantStep.Expected["status"] != "active" {
		t.Fatalf("unexpected Decision grant expectation: %+v", decisionGrantStep.Expected)
	}
	for _, field := range []string{"allowed_resources", "allowed_increments", "description_edits"} {
		if _, present := decisionGrantBody[field]; present {
			t.Fatalf("Decision grant unexpectedly contains %s: %+v", field, decisionGrantBody)
		}
		if _, present := decisionGrantStep.Expected[field]; present {
			t.Fatalf("Decision grant expectation unexpectedly contains %s: %+v", field, decisionGrantStep.Expected)
		}
	}

	decisionConnectionStep := state.Steps[6]
	decisionConnectionPayload := scopedTestPayload(t, decisionConnectionStep)
	decisionConnectionBody := scopedTestObject(t, decisionConnectionPayload["connection"], "Decision connection")
	if decisionConnectionStep.Endpoint != "/v1/administration/connections" || decisionConnectionStep.ManagerGrant != request.DecisionManager || decisionConnectionPayload["manager_grant"] != request.DecisionManager || decisionConnectionPayload["action"] != "issue" || decisionConnectionBody["id"] != decisionConnection || decisionConnectionBody["participant"] != request.Participant || decisionConnectionBody["target_ledger"] != "decision" || decisionConnectionBody["purpose"] != request.DecisionPurpose || !reflect.DeepEqual(decisionConnectionBody["actions"], []interface{}{"read"}) {
		t.Fatalf("unexpected Decision connection step: %+v %+v", decisionConnectionStep, decisionConnectionPayload)
	}
	if !setupConnectionChangesValid(decisionConnectionStep.Changes) || decisionConnectionStep.Changes[0].Meta["management_authority"] != request.DecisionManager || decisionConnectionStep.Changes[0].Meta["tenant"] != scopedTestTenant || !reflect.DeepEqual(decisionConnectionStep.Changes[0].Meta["actions"], []interface{}{"read"}) {
		t.Fatalf("unexpected Decision connection changes: %+v", decisionConnectionStep.Changes)
	}

	decisionCredentialStep := state.Steps[9]
	decisionCredentialPayload := scopedTestPayload(t, decisionCredentialStep)
	decisionCredentialBody := scopedTestObject(t, decisionCredentialPayload["credential"], "Decision credential")
	if decisionCredentialStep.Endpoint != "/v1/administration/credentials" || decisionCredentialStep.ManagerGrant != request.DecisionManager || decisionCredentialPayload["manager_grant"] != request.DecisionManager || decisionCredentialPayload["target_ledger"] != "decision" || decisionCredentialPayload["action"] != "issue" || decisionCredentialBody["id"] != decisionCredential || decisionCredentialBody["subject"] != request.Participant || decisionCredentialBody["participant"] != request.Participant || decisionCredentialBody["issuer"] != "local-synthetic-issuer" || decisionCredentialBody["audience"] != "garden-local-synthetic" || !reflect.DeepEqual(decisionCredentialBody["scopes"], []interface{}{"ledger.observe-decision:decision"}) {
		t.Fatalf("unexpected Decision credential step: %+v %+v", decisionCredentialStep, decisionCredentialPayload)
	}
	if decisionCredentialBody["participant_public_key"] != request.ParticipantPublicKey || decisionCredentialBody["participant_key_algorithm"] != key.Algorithm || decisionCredentialBody["participant_key_fingerprint"] != key.Fingerprint {
		t.Fatalf("unexpected Decision credential key binding: %+v", decisionCredentialBody)
	}

	binding := scopedObservationBindingFor(state, request, key, scopedTestTenant, "local-synthetic-issuer", "garden-local-synthetic")
	if binding.Decision == nil || binding.Decision.TargetLedger != "decision" || binding.Decision.CredentialID != decisionCredential || binding.Decision.ConnectionID != decisionConnection || binding.Decision.GrantID != decisionGrant || binding.Decision.TargetResource != request.DecisionID || binding.Decision.Purpose != request.DecisionPurpose || !reflect.DeepEqual(binding.Decision.Scopes, []string{"ledger.observe-decision:decision"}) || binding.Decision.PolicyVersion != governance.DecisionObservationPolicyVersion || binding.Decision.AllowedResources != nil || binding.Decision.AllowedIncrements != nil {
		t.Fatalf("unexpected Decision binding: %+v", binding.Decision)
	}
	if binding.Product.CredentialID != productCredential || binding.Organisation.CredentialID != organisationCredential {
		t.Fatalf("Decision binding changed legacy bindings: %+v", binding)
	}

	legacyRequest, _ := scopedTestRequest(t)
	legacyState := planScopedObservationEnrollment(legacyRequest, key, scopedTestTenant, "local-synthetic-issuer", "garden-local-synthetic", "https://127.0.0.1:4443", "fingerprint", from, until)
	legacyBinding := scopedObservationBindingFor(legacyState, legacyRequest, key, scopedTestTenant, "local-synthetic-issuer", "garden-local-synthetic")
	if legacyBinding.Decision != nil {
		t.Fatalf("legacy binding unexpectedly contains Decision target: %+v", legacyBinding.Decision)
	}
	legacyJSON, err := json.Marshal(legacyBinding)
	if err != nil {
		t.Fatal(err)
	}
	var legacyRaw map[string]interface{}
	if err := json.Unmarshal(legacyJSON, &legacyRaw); err != nil {
		t.Fatal(err)
	}
	if _, present := legacyRaw["decision"]; present {
		t.Fatalf("legacy binding JSON unexpectedly included Decision: %s", legacyJSON)
	}
	for _, target := range []string{"product", "organisation"} {
		targetRaw, ok := legacyRaw[target].(map[string]interface{})
		if !ok {
			t.Fatalf("legacy binding %s target unavailable: %s", target, legacyJSON)
		}
		if _, present := targetRaw["purpose"]; present {
			t.Fatalf("legacy binding %s target unexpectedly included purpose: %s", target, legacyJSON)
		}
	}
	decisionJSON, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	var decoded scopedObservationBinding
	if err := json.Unmarshal(decisionJSON, &decoded); err != nil || !reflect.DeepEqual(decoded, binding) {
		t.Fatalf("Decision binding JSON round-trip failed: %+v %v", decoded, err)
	}
}

func TestScopedObservationDecisionRequestValidation(t *testing.T) {
	base, _ := scopedTestRequest(t)
	if _, _, err := validateScopedObservationParticipantRequest(base); err != nil {
		t.Fatalf("legacy request rejected: %v", err)
	}
	valid := base
	valid.DecisionID = "decision:exact-review"
	valid.DecisionPurpose = "exact-review-decision-observation"
	valid.DecisionManager = "grant:decision-manager"
	if _, _, err := validateScopedObservationParticipantRequest(valid); err != nil {
		t.Fatalf("valid Decision request rejected: %v", err)
	}
	for name, mutate := range map[string]func(*scopedObservationParticipantRequest){
		"missing manager":             func(r *scopedObservationParticipantRequest) { r.DecisionManager = "" },
		"missing resource":            func(r *scopedObservationParticipantRequest) { r.DecisionID = "" },
		"missing purpose":             func(r *scopedObservationParticipantRequest) { r.DecisionPurpose = "" },
		"shared Product manager":      func(r *scopedObservationParticipantRequest) { r.DecisionManager = r.ProductManager },
		"shared Organisation manager": func(r *scopedObservationParticipantRequest) { r.DecisionManager = r.OrganisationManager },
		"wildcard resource":           func(r *scopedObservationParticipantRequest) { r.DecisionID = "*" },
		"padded resource":             func(r *scopedObservationParticipantRequest) { r.DecisionID = " decision:exact-review" },
		"oversized resource":          func(r *scopedObservationParticipantRequest) { r.DecisionID = strings.Repeat("d", 513) },
		"wildcard purpose":            func(r *scopedObservationParticipantRequest) { r.DecisionPurpose = "*" },
		"padded purpose":              func(r *scopedObservationParticipantRequest) { r.DecisionPurpose = " purpose" },
		"oversized purpose":           func(r *scopedObservationParticipantRequest) { r.DecisionPurpose = strings.Repeat("p", 257) },
		"invalid manager":             func(r *scopedObservationParticipantRequest) { r.DecisionManager = "manage:decision" },
	} {
		t.Run(name, func(t *testing.T) {
			request := valid
			mutate(&request)
			if _, _, err := validateScopedObservationParticipantRequest(request); err == nil {
				t.Fatal("invalid Decision request accepted")
			}
		})
	}
}

type scopedTestHistoryRequest struct {
	nodeID, manager, linkID string
}

type scopedTestAuthorityRequest struct {
	id, manager string
}

type scopedTestPostEvent struct {
	key, endpoint, action, id, manager string
}

type scopedFakeLedger struct {
	t                 *testing.T
	now               time.Time
	verifier          auth.Verifier
	mu                sync.Mutex
	seq               int64
	nodes             map[string]map[string]interface{}
	titles            map[string]string
	history           map[string][]domain.Operation
	posts             map[string]int
	totalPosts        int
	historyCalls      map[string]int
	authorityCalls    map[string]int
	historyRequests   []scopedTestHistoryRequest
	authorityRequests []scopedTestAuthorityRequest
	drop              map[string]bool
	events            []scopedTestPostEvent
}

func newScopedFakeLedger(t *testing.T, public ed25519.PublicKey, now time.Time) *scopedFakeLedger {
	t.Helper()
	return &scopedFakeLedger{
		t:              t,
		now:            now,
		verifier:       auth.Verifier{PublicKey: public, Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Now: func() time.Time { return now }},
		nodes:          map[string]map[string]interface{}{},
		titles:         map[string]string{},
		history:        map[string][]domain.Operation{},
		posts:          map[string]int{},
		historyCalls:   map[string]int{},
		authorityCalls: map[string]int{},
		drop:           map[string]bool{},
	}
}

func scopedTestClone(value map[string]interface{}) map[string]interface{} {
	if value == nil {
		return nil
	}
	result := make(map[string]interface{}, len(value))
	for key, item := range value {
		result[key] = item
	}
	return result
}

func scopedTestString(value interface{}) string {
	text, _ := value.(string)
	return text
}

func scopedTestPostKey(endpoint, action string) string {
	switch endpoint {
	case "/v1/administration/participants":
		return "participants:" + action
	case "/v1/administration/grants":
		return "grants:" + action
	case "/v1/administration/connections":
		return "connections:" + action
	case "/v1/administration/credentials":
		return "credentials:" + action
	default:
		return endpoint + ":" + action
	}
}

func (f *scopedFakeLedger) dropNext(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.drop[key] = true
}

func (f *scopedFakeLedger) postCount(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.posts[key]
}

func (f *scopedFakeLedger) totalPostCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.totalPosts
}

func (f *scopedFakeLedger) requests() ([]scopedTestHistoryRequest, []scopedTestAuthorityRequest, []scopedTestPostEvent) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]scopedTestHistoryRequest(nil), f.historyRequests...), append([]scopedTestAuthorityRequest(nil), f.authorityRequests...), append([]scopedTestPostEvent(nil), f.events...)
}

func (f *scopedFakeLedger) nodeMeta(id string) map[string]interface{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return scopedTestClone(f.nodes[id])
}

func (f *scopedFakeLedger) nodeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.nodes)
}

func (f *scopedFakeLedger) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		f.t.Errorf("fake ledger missing bearer credential for %s", r.URL.Path)
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	if _, err := f.verifier.Authenticate(r.Context(), strings.TrimPrefix(header, "Bearer "), "people.grant"); err != nil {
		f.t.Errorf("fake ledger authentication failed for %s: %v", r.URL.Path, err)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	switch r.URL.Path {
	case "/v1/administration/authority-history":
		if r.Method != http.MethodGet {
			http.Error(w, "invalid method", http.StatusMethodNotAllowed)
			return
		}
		f.handleHistory(w, r)
	case "/v1/administration/authority":
		if r.Method != http.MethodGet {
			http.Error(w, "invalid method", http.StatusMethodNotAllowed)
			return
		}
		f.handleAuthority(w, r)
	case "/v1/administration/participants", "/v1/administration/grants", "/v1/administration/connections", "/v1/administration/credentials":
		if r.Method != http.MethodPost {
			http.Error(w, "invalid method", http.StatusMethodNotAllowed)
			return
		}
		f.handlePost(w, r)
	default:
		f.t.Errorf("fake ledger unexpected endpoint: %s %s", r.Method, r.URL.Path)
		http.Error(w, "unexpected endpoint", http.StatusNotFound)
	}
}

func (f *scopedFakeLedger) handlePost(w http.ResponseWriter, r *http.Request) {
	var payload map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		f.t.Errorf("fake ledger invalid payload for %s: %v", r.URL.Path, err)
		http.Error(w, "invalid payload", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	operation, key, err := f.commit(r.URL.Path, scopedTestString(payload["manager_grant"]), payload)
	drop := f.drop[key]
	if drop {
		f.drop[key] = false
	}
	f.mu.Unlock()
	if err != nil {
		f.t.Errorf("fake ledger rejected request: %v", err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if drop {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			f.t.Error("fake ledger cannot drop response")
			return
		}
		connection, _, err := hijacker.Hijack()
		if err != nil {
			f.t.Errorf("fake ledger hijack failed: %v", err)
			return
		}
		_ = connection.Close()
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(operation)
}

func (f *scopedFakeLedger) commit(endpoint, manager string, payload map[string]interface{}) (domain.Operation, string, error) {
	action := scopedTestString(payload["action"])
	var id string
	switch endpoint {
	case "/v1/administration/participants":
		id = scopedTestString(scopedTestObjectOrNil(payload["participant"])["id"])
	case "/v1/administration/grants":
		id = scopedTestString(scopedTestObjectOrNil(payload["grant"])["id"])
	case "/v1/administration/connections":
		id = scopedTestString(scopedTestObjectOrNil(payload["connection"])["id"])
	case "/v1/administration/credentials":
		id = scopedTestString(scopedTestObjectOrNil(payload["credential"])["id"])
	}
	if id == "" || action == "" || manager == "" {
		return domain.Operation{}, "", fmt.Errorf("incomplete administrative request")
	}
	key := scopedTestPostKey(endpoint, action)
	f.posts[key]++
	f.totalPosts++
	f.events = append(f.events, scopedTestPostEvent{key: key, endpoint: endpoint, action: action, id: id, manager: manager})

	var title string
	var meta map[string]interface{}
	var changes []domain.Change
	switch endpoint {
	case "/v1/administration/participants":
		participant := scopedTestObjectOrNil(payload["participant"])
		if action == "create" {
			if f.nodes[id] != nil {
				return domain.Operation{}, key, fmt.Errorf("participant already exists")
			}
			title = scopedTestString(participant["title"])
			if title == "" {
				title = "Participant"
			}
			meta = map[string]interface{}{"kind": "participant", "tenant": scopedTestTenant, "status": "active", "granting_authority": manager, "recorded_by": "person:owner"}
			changes = []domain.Change{{Kind: domain.ChangeCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": meta}}}
		} else if action == "revoke" {
			if f.nodes[id] == nil || f.nodes[id]["status"] != "active" {
				return domain.Operation{}, key, fmt.Errorf("participant unavailable")
			}
			title = f.titles[id]
			meta = scopedTestClone(f.nodes[id])
			meta["status"] = "revoked"
			meta["revoked_at"] = f.now.UTC().Format(time.RFC3339Nano)
			meta["revoked_by"] = "person:owner"
			meta["management_authority"] = manager
			changes = []domain.Change{{Kind: domain.ChangeAmendNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": meta}}}
		}
	case "/v1/administration/grants":
		grant := scopedTestObjectOrNil(payload["grant"])
		if action == "create" {
			if f.nodes[id] != nil {
				return domain.Operation{}, key, fmt.Errorf("grant already exists")
			}
			permission := scopedTestString(grant["permission"])
			title = "Scoped authority grant"
			meta = map[string]interface{}{"kind": "authority-grant", "subject": grant["subject"], "permission": permission, "target_ledger": grant["target_ledger"], "effective_from": grant["effective_from"], "effective_until": grant["effective_until"], "status": "active", "grantor": "person:owner", "granting_authority": manager}
			if permission == "observe-product" || permission == "observe-entity" || permission == "observe-decision" {
				meta["target_resource"] = grant["target_resource"]
				meta["purpose"] = grant["purpose"]
				meta["policy_version"] = grant["policy_version"]
			}
			if permission == "observe-product" {
				meta["allowed_resources"] = grant["allowed_resources"]
				meta["allowed_increments"] = grant["allowed_increments"]
			}
			changes = []domain.Change{{Kind: domain.ChangeCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": meta}}}
		} else if action == "revoke" {
			if f.nodes[id] == nil || f.nodes[id]["status"] != "active" {
				return domain.Operation{}, key, fmt.Errorf("grant unavailable")
			}
			title = f.titles[id]
			meta = scopedTestClone(f.nodes[id])
			meta["status"] = "revoked"
			meta["revoked_at"] = f.now.UTC().Format(time.RFC3339Nano)
			meta["amended_by"] = "person:owner"
			meta["management_authority"] = manager
			changes = []domain.Change{{Kind: domain.ChangeAmendNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": meta}}}
		}
	case "/v1/administration/connections":
		connection := scopedTestObjectOrNil(payload["connection"])
		linkID := "link:connection:" + strings.TrimPrefix(id, "connection:")
		if action == "issue" {
			if f.nodes[id] != nil {
				return domain.Operation{}, key, fmt.Errorf("connection already exists")
			}
			title = "Trusted Connection"
			meta = map[string]interface{}{"kind": "trusted-connection", "tenant": scopedTestTenant, "participant": connection["participant"], "target_ledger": connection["target_ledger"], "purpose": connection["purpose"], "actions": connection["actions"], "effective_from": connection["effective_from"], "effective_until": connection["effective_until"], "status": "active", "management_authority": manager, "recorded_by": "person:owner"}
			changes = []domain.Change{
				{Kind: domain.ChangeCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": meta}},
				{Kind: domain.ChangeCreateLink, Payload: map[string]interface{}{"link_id": linkID, "from_node_id": id, "to_node_id": connection["participant"], "type": "connects-participant", "meta": map[string]interface{}{"tenant": scopedTestTenant}}},
			}
		} else if action == "revoke" {
			if f.nodes[id] == nil || f.nodes[id]["status"] != "active" {
				return domain.Operation{}, key, fmt.Errorf("connection unavailable")
			}
			title = f.titles[id]
			meta = scopedTestClone(f.nodes[id])
			meta["status"] = "revoked"
			meta["revoked_at"] = f.now.UTC().Format(time.RFC3339Nano)
			meta["revoked_by"] = "person:owner"
			meta["management_authority"] = manager
			changes = []domain.Change{
				{Kind: domain.ChangeAmendNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": meta}},
				{Kind: domain.ChangeRetireLink, Payload: map[string]interface{}{"link_id": linkID}},
			}
		}
	case "/v1/administration/credentials":
		credential := scopedTestObjectOrNil(payload["credential"])
		target := scopedTestString(payload["target_ledger"])
		if action == "issue" {
			if f.nodes[id] != nil {
				return domain.Operation{}, key, fmt.Errorf("credential already exists")
			}
			title = "Participant credential"
			meta = map[string]interface{}{"kind": "participant-credential", "tenant": scopedTestTenant, "subject": credential["subject"], "participant": credential["participant"], "issuer": credential["issuer"], "audience": credential["audience"], "target_ledger": target, "allowed_scopes": credential["scopes"], "effective_from": credential["effective_from"], "effective_until": credential["effective_until"], "status": "active", "granting_authority": manager, "recorded_by": "person:owner"}
			for _, field := range []string{"participant_public_key", "participant_key_algorithm", "participant_key_fingerprint"} {
				if value := scopedTestString(credential[field]); value != "" {
					meta[field] = value
				}
			}
			changes = []domain.Change{{Kind: domain.ChangeCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": meta}}}
		} else if action == "revoke" {
			if f.nodes[id] == nil || f.nodes[id]["status"] != "active" {
				return domain.Operation{}, key, fmt.Errorf("credential unavailable")
			}
			title = f.titles[id]
			meta = scopedTestClone(f.nodes[id])
			meta["status"] = "revoked"
			meta["revoked_at"] = f.now.UTC().Format(time.RFC3339Nano)
			meta["revoked_by"] = "person:owner"
			meta["management_authority"] = manager
			changes = []domain.Change{{Kind: domain.ChangeAmendNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": meta}}}
		}
	default:
		return domain.Operation{}, key, fmt.Errorf("unexpected endpoint")
	}
	if len(changes) == 0 || meta == nil || title == "" {
		return domain.Operation{}, key, fmt.Errorf("invalid administrative action")
	}
	f.nodes[id] = scopedTestClone(meta)
	f.titles[id] = title
	operation := f.operation(changes)
	f.history[id] = append([]domain.Operation{operation}, f.history[id]...)
	return operation, key, nil
}

func scopedTestObjectOrNil(value interface{}) map[string]interface{} {
	object, _ := value.(map[string]interface{})
	return object
}

func (f *scopedFakeLedger) operation(changes []domain.Change) domain.Operation {
	f.seq++
	return domain.Operation{ID: fmt.Sprintf("op:scoped-%d", f.seq), Seq: f.seq, ActorID: "person:owner", PlanID: fmt.Sprintf("plan:scoped-%d", f.seq), PlanHash: fmt.Sprintf("sha256:scoped-%d", f.seq), Changes: changes}
}

func (f *scopedFakeLedger) handleHistory(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	manager, nodeID, linkID := query.Get("manager_grant"), query.Get("node_id"), query.Get("link_id")
	if manager == "" || nodeID == "" {
		http.Error(w, "invalid history query", http.StatusBadRequest)
		return
	}
	if linkID != "" {
		if !strings.HasPrefix(nodeID, "connection:") || linkID != "link:connection:"+strings.TrimPrefix(nodeID, "connection:") {
			http.Error(w, "invalid history query", http.StatusBadRequest)
			return
		}
	} else if strings.HasPrefix(nodeID, "connection:") {
		http.Error(w, "invalid history query", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.historyCalls[nodeID]++
	f.historyRequests = append(f.historyRequests, scopedTestHistoryRequest{nodeID: nodeID, manager: manager, linkID: linkID})
	operations := append([]domain.Operation(nil), f.history[nodeID]...)
	f.mu.Unlock()
	if operations == nil {
		operations = make([]domain.Operation, 0)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(operations)
}

func (f *scopedFakeLedger) handleAuthority(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	manager, id := query.Get("manager_grant"), query.Get("id")
	if manager == "" || id == "" {
		http.Error(w, "invalid authority query", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.authorityCalls[id]++
	f.authorityRequests = append(f.authorityRequests, scopedTestAuthorityRequest{id: id, manager: manager})
	meta := scopedTestClone(f.nodes[id])
	title := f.titles[id]
	f.mu.Unlock()
	if meta == nil {
		http.Error(w, "authority denied", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(domain.Node{ID: id, Title: title, Meta: meta})
}

type scopedTestEnvironment struct {
	dir            string
	cert           string
	service        string
	now            time.Time
	ownerPrivate   ed25519.PrivateKey
	ledger         *scopedFakeLedger
	request        scopedObservationParticipantRequest
	participantKey auth.ParticipantKey
}

func newScopedTestEnvironment(t *testing.T) *scopedTestEnvironment {
	t.Helper()
	request, participantKey := scopedTestRequest(t)
	return newScopedTestEnvironmentWithRequest(t, request, participantKey)
}

func newScopedTestEnvironmentWithRequest(t *testing.T, request scopedObservationParticipantRequest, participantKey auth.ParticipantKey) *scopedTestEnvironment {
	t.Helper()
	public, private := scopedTestKey(t)
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ledger := newScopedFakeLedger(t, public, now)
	server := httptest.NewTLSServer(ledger)
	t.Cleanup(server.Close)
	dir := filepath.Join(t.TempDir(), "owner")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cert := scopedTestCertificate(t, dir, server)
	return &scopedTestEnvironment{dir: dir, cert: cert, service: server.URL, now: now, ownerPrivate: private, ledger: ledger, request: request, participantKey: participantKey}
}

func scopedTestCertificate(t *testing.T, dir string, server *httptest.Server) string {
	t.Helper()
	cert := filepath.Join(dir, "service.crt")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(cert, data, 0600); err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestScopedObservationParticipantEnrollmentReconcilesLostResponse(t *testing.T) {
	env := newScopedTestEnvironment(t)
	env.ledger.dropNext("participants:create")
	if _, err := setupScopedObservationParticipant(context.Background(), env.dir, env.service, env.cert, "fingerprint", env.request, env.ownerPrivate, env.now); err == nil || !strings.Contains(err.Error(), "uncertain") {
		t.Fatalf("lost participant response not kept uncertain: %v", err)
	}
	stateName := "scoped-observation-" + env.request.Attempt + ".json"
	attempted, err := loadNamedSetup(env.dir, stateName)
	if err != nil || !attempted.Steps[0].Attempted || attempted.Steps[0].Confirmed {
		t.Fatalf("participant attempt marker unavailable: %+v %v", attempted, err)
	}
	if env.ledger.postCount("participants:create") != 1 || env.ledger.totalPostCount() != 1 {
		t.Fatalf("lost response caused duplicate dispatch: total=%d", env.ledger.totalPostCount())
	}
	historyBefore, authorityBefore, _ := env.ledger.requests()
	if len(historyBefore) != 0 || len(authorityBefore) != 0 {
		t.Fatalf("lost participant response was not inspected before retry: history=%v authority=%v", historyBefore, authorityBefore)
	}

	state, err := setupScopedObservationParticipant(context.Background(), env.dir, env.service, env.cert, "fingerprint", env.request, env.ownerPrivate, env.now)
	if err != nil {
		t.Fatalf("participant enrolment reconciliation: %v", err)
	}
	if env.ledger.postCount("participants:create") != 1 || env.ledger.totalPostCount() != 7 {
		t.Fatalf("reconciled enrolment duplicated or missed effects: participant=%d total=%d", env.ledger.postCount("participants:create"), env.ledger.totalPostCount())
	}
	for index, step := range state.Steps {
		if !step.Confirmed {
			t.Fatalf("step %d was not confirmed", index)
		}
	}
	historyRequests, _, _ := env.ledger.requests()
	if len(historyRequests) != 1 || historyRequests[0].nodeID != env.request.Participant || historyRequests[0].manager != env.request.ProductManager || historyRequests[0].linkID != "" {
		t.Fatalf("unexpected participant authority-history request: %+v", historyRequests)
	}
	if env.ledger.nodeCount() != 7 {
		t.Fatalf("unexpected enrolled node count: %d", env.ledger.nodeCount())
	}

	bindingPath := filepath.Join(env.dir, "scoped-observation-binding-"+env.request.Attempt+".json")
	info, err := os.Lstat(bindingPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("scoped observation binding unavailable: %v %v", info, err)
	}
	data, err := os.ReadFile(bindingPath)
	if err != nil {
		t.Fatal(err)
	}
	var binding scopedObservationBinding
	if err := json.Unmarshal(data, &binding); err != nil {
		t.Fatal(err)
	}
	wantBinding := scopedObservationBindingFor(state, env.request, env.participantKey, scopedTestTenant, "local-synthetic-issuer", "garden-local-synthetic")
	if !reflect.DeepEqual(binding, wantBinding) {
		t.Fatalf("scoped observation binding mismatch: got %+v want %+v", binding, wantBinding)
	}

	posts := env.ledger.totalPostCount()
	reloaded, err := setupScopedObservationParticipant(context.Background(), env.dir, env.service, env.cert, "fingerprint", env.request, env.ownerPrivate, env.now)
	if err != nil || env.ledger.totalPostCount() != posts || !setupStatePlanMatches(reloaded, state) {
		t.Fatalf("completed enrolment was dispatched again: posts=%d state=%+v err=%v", env.ledger.totalPostCount(), reloaded, err)
	}
	historyRequests, _, _ = env.ledger.requests()
	if len(historyRequests) < 2 {
		t.Fatalf("completed enrolment was not verified through authority history: %+v", historyRequests)
	}
}

func TestScopedObservationParticipantRevocationReconcilesAndBlocksReenrolment(t *testing.T) {
	env := newScopedTestEnvironment(t)
	state, err := setupScopedObservationParticipant(context.Background(), env.dir, env.service, env.cert, "fingerprint", env.request, env.ownerPrivate, env.now)
	if err != nil {
		t.Fatalf("enrolment before revocation: %v", err)
	}
	for index, step := range state.Steps {
		if !step.Confirmed {
			t.Fatalf("step %d was not confirmed", index)
		}
	}
	productGrant, organisationGrant, productConnection, organisationConnection, productCredential, organisationCredential := scopedObservationParticipantIDs(env.request.Attempt)
	beforePosts := env.ledger.totalPostCount()
	env.ledger.dropNext("participants:revoke")
	revocationRequest := scopedObservationRevocationRequest{Attempt: env.request.Attempt, Participant: env.request.Participant}
	if err := revokeScopedObservationParticipant(context.Background(), env.dir, env.service, env.cert, "fingerprint", revocationRequest, env.ownerPrivate, env.now); err == nil || !strings.Contains(err.Error(), "uncertain") {
		t.Fatalf("lost participant revocation response not kept uncertain: %v", err)
	}
	revocationName := "scoped-observation-revocation-" + env.request.Attempt + ".json"
	attempted, err := loadNamedSetup(env.dir, revocationName)
	if err != nil || len(attempted.Steps) != 7 || !attempted.Steps[6].Attempted || attempted.Steps[6].Confirmed {
		t.Fatalf("revocation attempt marker unavailable: %+v %v", attempted, err)
	}
	if env.ledger.totalPostCount() != beforePosts+7 {
		t.Fatalf("unexpected revocation dispatch count: got %d want %d", env.ledger.totalPostCount(), beforePosts+7)
	}
	_, _, events := env.ledger.requests()
	revocationEvents := events[len(events)-7:]
	wantEvents := []scopedTestPostEvent{
		{key: "credentials:revoke", endpoint: "/v1/administration/credentials", action: "revoke", id: productCredential, manager: env.request.ProductManager},
		{key: "credentials:revoke", endpoint: "/v1/administration/credentials", action: "revoke", id: organisationCredential, manager: env.request.OrganisationManager},
		{key: "connections:revoke", endpoint: "/v1/administration/connections", action: "revoke", id: productConnection, manager: env.request.ProductManager},
		{key: "connections:revoke", endpoint: "/v1/administration/connections", action: "revoke", id: organisationConnection, manager: env.request.OrganisationManager},
		{key: "grants:revoke", endpoint: "/v1/administration/grants", action: "revoke", id: productGrant, manager: env.request.ProductManager},
		{key: "grants:revoke", endpoint: "/v1/administration/grants", action: "revoke", id: organisationGrant, manager: env.request.OrganisationManager},
		{key: "participants:revoke", endpoint: "/v1/administration/participants", action: "revoke", id: env.request.Participant, manager: env.request.ProductManager},
	}
	if !reflect.DeepEqual(revocationEvents, wantEvents) {
		t.Fatalf("unexpected revocation order or authority: got %+v want %+v", revocationEvents, wantEvents)
	}

	if err := revokeScopedObservationParticipant(context.Background(), env.dir, env.service, env.cert, "fingerprint", revocationRequest, env.ownerPrivate, env.now); err != nil {
		t.Fatalf("participant revocation reconciliation: %v", err)
	}
	if env.ledger.totalPostCount() != beforePosts+7 {
		t.Fatalf("revocation reconciliation retried effects: total=%d", env.ledger.totalPostCount())
	}
	revocation, err := loadNamedSetup(env.dir, revocationName)
	if err != nil {
		t.Fatal(err)
	}
	for index, step := range revocation.Steps {
		if !step.Confirmed {
			t.Fatalf("revocation step %d was not confirmed", index)
		}
	}
	historyRequests, authorityRequests, _ := env.ledger.requests()
	if len(historyRequests) != 3 || historyRequests[0].nodeID != productConnection || historyRequests[0].manager != env.request.ProductManager || historyRequests[0].linkID != "link:connection:"+strings.TrimPrefix(productConnection, "connection:") || historyRequests[1].nodeID != organisationConnection || historyRequests[1].manager != env.request.OrganisationManager || historyRequests[2].nodeID != env.request.Participant || historyRequests[2].manager != env.request.ProductManager || historyRequests[2].linkID != "" {
		t.Fatalf("unexpected revocation history requests: %+v", historyRequests)
	}
	wantAuthority := []scopedTestAuthorityRequest{{productCredential, env.request.ProductManager}, {organisationCredential, env.request.OrganisationManager}, {productGrant, env.request.ProductManager}, {organisationGrant, env.request.OrganisationManager}}
	if !reflect.DeepEqual(authorityRequests, wantAuthority) {
		t.Fatalf("unexpected revocation authority requests: %+v", authorityRequests)
	}

	for _, id := range []string{productCredential, organisationCredential, productConnection, organisationConnection, productGrant, organisationGrant, env.request.Participant} {
		meta := env.ledger.nodeMeta(id)
		if meta == nil || meta["status"] != "revoked" {
			t.Fatalf("node %s not revoked: %+v", id, meta)
		}
	}
	if env.ledger.nodeCount() != 7 {
		t.Fatalf("revocation changed unrelated nodes: %d", env.ledger.nodeCount())
	}
	if _, err := setupScopedObservationParticipant(context.Background(), env.dir, env.service, env.cert, "fingerprint", env.request, env.ownerPrivate, env.now); err == nil || !strings.Contains(err.Error(), "re-enrolment") {
		t.Fatalf("revoked attempt re-enrolled: %v", err)
	}
	if env.ledger.totalPostCount() != beforePosts+7 {
		t.Fatalf("re-enrolment refusal dispatched effects: total=%d", env.ledger.totalPostCount())
	}
}

func TestScopedObservationDecisionEnrollmentAndRevocationReconcile(t *testing.T) {
	request, participantKey := scopedTestDecisionRequest(t)
	env := newScopedTestEnvironmentWithRequest(t, request, participantKey)
	state, err := setupScopedObservationParticipant(context.Background(), env.dir, env.service, env.cert, "fingerprint", request, env.ownerPrivate, env.now)
	if err != nil {
		t.Fatalf("Decision enrolment: %v", err)
	}
	if len(state.Steps) != 10 {
		t.Fatalf("unexpected Decision enrolment step count: %d", len(state.Steps))
	}
	for index, step := range state.Steps {
		if !step.Confirmed {
			t.Fatalf("Decision enrolment step %d was not confirmed", index)
		}
	}
	if env.ledger.nodeCount() != 10 || env.ledger.totalPostCount() != 10 {
		t.Fatalf("unexpected Decision enrolment effects: nodes=%d posts=%d", env.ledger.nodeCount(), env.ledger.totalPostCount())
	}
	if env.ledger.postCount("grants:create") != 3 || env.ledger.postCount("connections:issue") != 3 || env.ledger.postCount("credentials:issue") != 3 || env.ledger.postCount("participants:create") != 1 {
		t.Fatalf("unexpected Decision enrolment dispatch counts")
	}

	productGrant, organisationGrant, productConnection, organisationConnection, productCredential, organisationCredential := scopedObservationParticipantIDs(request.Attempt)
	decisionGrant, decisionConnection, decisionCredential := scopedObservationDecisionParticipantIDs(request.Attempt)
	decisionGrantMeta := env.ledger.nodeMeta(decisionGrant)
	if decisionGrantMeta == nil || decisionGrantMeta["kind"] != "authority-grant" || decisionGrantMeta["status"] != "active" || decisionGrantMeta["permission"] != "observe-decision" || decisionGrantMeta["target_ledger"] != "decision" || decisionGrantMeta["target_resource"] != request.DecisionID || decisionGrantMeta["purpose"] != request.DecisionPurpose || decisionGrantMeta["policy_version"] != governance.DecisionObservationPolicyVersion {
		t.Fatalf("unexpected Decision grant metadata: %+v", decisionGrantMeta)
	}
	for _, field := range []string{"allowed_resources", "allowed_increments", "description_edits"} {
		if _, present := decisionGrantMeta[field]; present {
			t.Fatalf("Decision grant metadata unexpectedly contains %s: %+v", field, decisionGrantMeta)
		}
	}
	decisionConnectionMeta := env.ledger.nodeMeta(decisionConnection)
	if decisionConnectionMeta == nil || decisionConnectionMeta["kind"] != "trusted-connection" || decisionConnectionMeta["status"] != "active" || decisionConnectionMeta["target_ledger"] != "decision" || decisionConnectionMeta["purpose"] != request.DecisionPurpose || decisionConnectionMeta["management_authority"] != request.DecisionManager || !reflect.DeepEqual(decisionConnectionMeta["actions"], []interface{}{"read"}) {
		t.Fatalf("unexpected Decision connection metadata: %+v", decisionConnectionMeta)
	}
	decisionCredentialMeta := env.ledger.nodeMeta(decisionCredential)
	if decisionCredentialMeta == nil || decisionCredentialMeta["kind"] != "participant-credential" || decisionCredentialMeta["status"] != "active" || decisionCredentialMeta["target_ledger"] != "decision" || !reflect.DeepEqual(decisionCredentialMeta["allowed_scopes"], []interface{}{"ledger.observe-decision:decision"}) {
		t.Fatalf("unexpected Decision credential metadata: %+v", decisionCredentialMeta)
	}

	bindingPath := filepath.Join(env.dir, "scoped-observation-binding-"+request.Attempt+".json")
	data, err := os.ReadFile(bindingPath)
	if err != nil {
		t.Fatal(err)
	}
	var binding scopedObservationBinding
	if err := json.Unmarshal(data, &binding); err != nil {
		t.Fatal(err)
	}
	if want := scopedObservationBindingFor(state, request, participantKey, scopedTestTenant, "local-synthetic-issuer", "garden-local-synthetic"); !reflect.DeepEqual(binding, want) {
		t.Fatalf("Decision binding mismatch: got %+v want %+v", binding, want)
	}

	beforePosts := env.ledger.totalPostCount()
	env.ledger.dropNext("participants:revoke")
	revocationRequest := scopedObservationRevocationRequest{Attempt: request.Attempt, Participant: request.Participant}
	if err := revokeScopedObservationParticipant(context.Background(), env.dir, env.service, env.cert, "fingerprint", revocationRequest, env.ownerPrivate, env.now); err == nil || !strings.Contains(err.Error(), "uncertain") {
		t.Fatalf("lost participant revocation response not kept uncertain: %v", err)
	}
	revocationName := "scoped-observation-revocation-" + request.Attempt + ".json"
	attempted, err := loadNamedSetup(env.dir, revocationName)
	if err != nil || len(attempted.Steps) != 10 || !attempted.Steps[9].Attempted || attempted.Steps[9].Confirmed {
		t.Fatalf("Decision revocation attempt marker unavailable: %+v %v", attempted, err)
	}
	if env.ledger.totalPostCount() != beforePosts+10 {
		t.Fatalf("unexpected Decision revocation dispatch count: got %d want %d", env.ledger.totalPostCount(), beforePosts+10)
	}
	_, _, events := env.ledger.requests()
	revocationEvents := events[len(events)-10:]
	wantEvents := []scopedTestPostEvent{
		{key: "credentials:revoke", endpoint: "/v1/administration/credentials", action: "revoke", id: productCredential, manager: request.ProductManager},
		{key: "credentials:revoke", endpoint: "/v1/administration/credentials", action: "revoke", id: organisationCredential, manager: request.OrganisationManager},
		{key: "credentials:revoke", endpoint: "/v1/administration/credentials", action: "revoke", id: decisionCredential, manager: request.DecisionManager},
		{key: "connections:revoke", endpoint: "/v1/administration/connections", action: "revoke", id: productConnection, manager: request.ProductManager},
		{key: "connections:revoke", endpoint: "/v1/administration/connections", action: "revoke", id: organisationConnection, manager: request.OrganisationManager},
		{key: "connections:revoke", endpoint: "/v1/administration/connections", action: "revoke", id: decisionConnection, manager: request.DecisionManager},
		{key: "grants:revoke", endpoint: "/v1/administration/grants", action: "revoke", id: productGrant, manager: request.ProductManager},
		{key: "grants:revoke", endpoint: "/v1/administration/grants", action: "revoke", id: organisationGrant, manager: request.OrganisationManager},
		{key: "grants:revoke", endpoint: "/v1/administration/grants", action: "revoke", id: decisionGrant, manager: request.DecisionManager},
		{key: "participants:revoke", endpoint: "/v1/administration/participants", action: "revoke", id: request.Participant, manager: request.ProductManager},
	}
	if !reflect.DeepEqual(revocationEvents, wantEvents) {
		t.Fatalf("unexpected Decision revocation order or authority: got %+v want %+v", revocationEvents, wantEvents)
	}

	if err := revokeScopedObservationParticipant(context.Background(), env.dir, env.service, env.cert, "fingerprint", revocationRequest, env.ownerPrivate, env.now); err != nil {
		t.Fatalf("Decision revocation reconciliation: %v", err)
	}
	if env.ledger.totalPostCount() != beforePosts+10 {
		t.Fatalf("Decision revocation reconciliation retried effects: total=%d", env.ledger.totalPostCount())
	}
	revocation, err := loadNamedSetup(env.dir, revocationName)
	if err != nil {
		t.Fatal(err)
	}
	for index, step := range revocation.Steps {
		if !step.Confirmed {
			t.Fatalf("Decision revocation step %d was not confirmed", index)
		}
	}
	historyRequests, authorityRequests, _ := env.ledger.requests()
	wantHistory := []scopedTestHistoryRequest{
		{nodeID: productConnection, manager: request.ProductManager, linkID: "link:connection:" + strings.TrimPrefix(productConnection, "connection:")},
		{nodeID: organisationConnection, manager: request.OrganisationManager, linkID: "link:connection:" + strings.TrimPrefix(organisationConnection, "connection:")},
		{nodeID: decisionConnection, manager: request.DecisionManager, linkID: "link:connection:" + strings.TrimPrefix(decisionConnection, "connection:")},
		{nodeID: request.Participant, manager: request.ProductManager},
	}
	if !reflect.DeepEqual(historyRequests, wantHistory) {
		t.Fatalf("unexpected Decision revocation history requests: got %+v want %+v", historyRequests, wantHistory)
	}
	wantAuthority := []scopedTestAuthorityRequest{
		{productCredential, request.ProductManager},
		{organisationCredential, request.OrganisationManager},
		{decisionCredential, request.DecisionManager},
		{productGrant, request.ProductManager},
		{organisationGrant, request.OrganisationManager},
		{decisionGrant, request.DecisionManager},
	}
	if !reflect.DeepEqual(authorityRequests, wantAuthority) {
		t.Fatalf("unexpected Decision revocation authority requests: got %+v want %+v", authorityRequests, wantAuthority)
	}

	for _, id := range []string{productCredential, organisationCredential, decisionCredential, productConnection, organisationConnection, decisionConnection, productGrant, organisationGrant, decisionGrant, request.Participant} {
		meta := env.ledger.nodeMeta(id)
		if meta == nil || meta["status"] != "revoked" {
			t.Fatalf("node %s not revoked: %+v", id, meta)
		}
	}
	if env.ledger.nodeCount() != 10 {
		t.Fatalf("Decision revocation changed unrelated nodes: %d", env.ledger.nodeCount())
	}
	if _, err := setupScopedObservationParticipant(context.Background(), env.dir, env.service, env.cert, "fingerprint", request, env.ownerPrivate, env.now); err == nil || !strings.Contains(err.Error(), "re-enrolment") {
		t.Fatalf("revoked Decision attempt re-enrolled: %v", err)
	}
	if env.ledger.totalPostCount() != beforePosts+10 {
		t.Fatalf("Decision re-enrolment refusal dispatched effects: total=%d", env.ledger.totalPostCount())
	}
}

func TestScopedObservationDecisionRevocationRejectsMalformedEnrolment(t *testing.T) {
	request, key := scopedTestDecisionRequest(t)
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	from, until := now.Add(-time.Minute).UTC(), now.Add(7*24*time.Hour).UTC()
	const service, fingerprint = "https://127.0.0.1:4443", "fingerprint"
	plan := func() setupState {
		state := planScopedObservationEnrollment(request, key, scopedTestTenant, "local-synthetic-issuer", "garden-local-synthetic", service, fingerprint, from, until)
		for index := range state.Steps {
			state.Steps[index].Confirmed = true
		}
		return state
	}
	revocationRequest := scopedObservationRevocationRequest{Attempt: request.Attempt, Participant: request.Participant}
	if _, err := scopedObservationRevocationPlan(plan(), revocationRequest, service, fingerprint); err != nil {
		t.Fatalf("valid Decision enrolment rejected for revocation: %v", err)
	}
	legacyRequest, legacyKey := scopedTestRequest(t)
	legacyState := planScopedObservationEnrollment(legacyRequest, legacyKey, scopedTestTenant, "local-synthetic-issuer", "garden-local-synthetic", service, fingerprint, from, until)
	for index := range legacyState.Steps {
		legacyState.Steps[index].Confirmed = true
	}
	if _, err := scopedObservationRevocationPlan(legacyState, scopedObservationRevocationRequest{Attempt: legacyRequest.Attempt, Participant: legacyRequest.Participant}, service, fingerprint); err != nil {
		t.Fatalf("valid legacy enrolment rejected for revocation: %v", err)
	}

	for name, mutate := range map[string]func(*setupState){
		"Decision allowed resources":      func(s *setupState) { s.Steps[3].Expected["allowed_resources"] = []interface{}{request.DecisionID} },
		"Decision allowed increments":     func(s *setupState) { s.Steps[3].Expected["allowed_increments"] = []interface{}{"contains"} },
		"Decision description edits":      func(s *setupState) { s.Steps[3].Expected["description_edits"] = []interface{}{} },
		"Decision policy version":         func(s *setupState) { s.Steps[3].Expected["policy_version"] = "garden.decision.observe.v2" },
		"Decision shared Product manager": func(s *setupState) { s.Steps[3].ManagerGrant = request.ProductManager },
		"Decision shared Org manager":     func(s *setupState) { s.Steps[3].ManagerGrant = request.OrganisationManager },
		"Decision connection writable":    func(s *setupState) { s.Steps[6].Changes[0].Meta["actions"] = []interface{}{"read", "apply"} },
		"Decision credential broad scope": func(s *setupState) {
			s.Steps[9].Expected["allowed_scopes"] = []interface{}{"ledger.observe-decision:decision", "ledger.observe:decision"}
		},
		"Decision credential wrong target": func(s *setupState) { s.Steps[9].Expected["target_ledger"] = "product" },
		"extra step plan": func(s *setupState) {
			s.Steps = append(s.Steps, setupStep{ID: "connection:extra-" + request.Attempt, ManagerGrant: request.DecisionManager})
		},
		"nine step plan": func(s *setupState) { s.Steps = s.Steps[:9] },
	} {
		t.Run(name, func(t *testing.T) {
			state := plan()
			mutate(&state)
			if _, err := scopedObservationRevocationPlan(state, revocationRequest, service, fingerprint); err == nil {
				t.Fatal("malformed Decision enrolment accepted for revocation")
			}
		})
	}
}

func TestScopedObservationParticipantHistoryRequiresNewestOperation(t *testing.T) {
	request, _ := scopedTestRequest(t)
	public, private := scopedTestKey(t)
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	createStep := scopedObservationParticipantStep(request, scopedTestTenant)
	createStep.Attempted = true
	createMeta := scopedTestClone(createStep.Changes[0].Meta)
	createOperation := domain.Operation{ID: "op:participant-create", Seq: 1, ActorID: "person:owner", PlanID: "plan:participant", PlanHash: "sha256:participant", Changes: []domain.Change{{Kind: domain.ChangeCreateNode, Payload: map[string]interface{}{"node_id": request.Participant, "title": request.Title, "meta": createMeta}}}}
	revokeMeta := scopedTestClone(createMeta)
	revokeMeta["status"] = "revoked"
	revokeMeta["revoked_at"] = now.UTC().Format(time.RFC3339Nano)
	revokeMeta["revoked_by"] = "person:owner"
	revokeMeta["management_authority"] = request.ProductManager
	revokeOperation := domain.Operation{ID: "op:participant-revoke", Seq: 2, ActorID: "person:owner", PlanID: "plan:participant-revoke", PlanHash: "sha256:participant-revoke", Changes: []domain.Change{{Kind: domain.ChangeAmendNode, Payload: map[string]interface{}{"node_id": request.Participant, "title": request.Title, "meta": revokeMeta}}}}

	var mu sync.Mutex
	operations := []domain.Operation{revokeOperation, createOperation}
	verifier := auth.Verifier{PublicKey: public, Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Now: func() time.Time { return now }}
	historyCalls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := verifier.Authenticate(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "people.grant"); err != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.URL.Path != "/v1/administration/authority-history" || r.Method != http.MethodGet || r.URL.Query().Get("manager_grant") != request.ProductManager || r.URL.Query().Get("node_id") != request.Participant || r.URL.Query().Get("link_id") != "" {
			http.Error(w, "invalid history request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		historyCalls++
		response := append([]domain.Operation(nil), operations...)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()
	dir := filepath.Join(t.TempDir(), "owner")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cert := scopedTestCertificate(t, dir, server)
	state := setupState{Service: server.URL, CertificateFingerprint: "fingerprint", CredentialID: "credential:participant", Expires: now.Add(time.Hour).Unix(), Steps: []setupStep{createStep}}
	if err := saveNamedSetup(dir, "participant-history.json", state, true); err != nil {
		t.Fatal(err)
	}
	if err := reconcileParticipantStep(context.Background(), dir, "participant-history.json", server.URL, cert, private, now, &state, &state.Steps[0], request.ProductManager); err == nil || !strings.Contains(err.Error(), "uncertain") {
		t.Fatalf("older matching operation accepted after later revocation: %v", err)
	}
	if state.Steps[0].Confirmed || historyCalls != 1 {
		t.Fatalf("conflicting participant history was confirmed: calls=%d state=%+v", historyCalls, state.Steps[0])
	}
	mu.Lock()
	operations = []domain.Operation{createOperation}
	mu.Unlock()
	if err := reconcileParticipantStep(context.Background(), dir, "participant-history.json", server.URL, cert, private, now, &state, &state.Steps[0], request.ProductManager); err != nil {
		t.Fatalf("newest matching participant operation rejected: %v", err)
	}
	if !state.Steps[0].Confirmed || historyCalls != 2 {
		t.Fatalf("newest participant operation not confirmed: calls=%d state=%+v", historyCalls, state.Steps[0])
	}
}
