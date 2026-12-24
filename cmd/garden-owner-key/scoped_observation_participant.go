package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
)

const scopedObservationBindingVersion = "garden.scoped-observation.binding.v1"

var (
	scopedObservationAttempt   = regexp.MustCompile(`^[0-9a-f]{24}$`)
	scopedObservationManagerID = regexp.MustCompile(`^grant:[A-Za-z0-9:_-]{1,190}$`)
)

// scopedObservationParticipantRequest describes one exact-review participant.
// Product, Organisation and optional Decision disclosure authority are supplied
// independently so no Ledger can silently inherit another's management
// authority.
type scopedObservationParticipantRequest struct {
	Attempt              string
	Participant          string
	Title                string
	ParticipantPublicKey string
	ProductRoot          string
	ProductContains      bool
	OrganisationEntity   string
	Purpose              string
	ProductManager       string
	OrganisationManager  string
	DecisionID           string
	DecisionPurpose      string
	DecisionManager      string
	Days                 int
}

type scopedObservationRevocationRequest struct {
	Attempt     string
	Participant string
}

type scopedObservationBinding struct {
	Version              string                          `json:"version"`
	Tenant               string                          `json:"tenant"`
	Participant          string                          `json:"participant"`
	Subject              string                          `json:"subject"`
	Issuer               string                          `json:"issuer"`
	Audience             string                          `json:"audience"`
	Purpose              string                          `json:"purpose"`
	Expires              int64                           `json:"expires"`
	Algorithm            string                          `json:"algorithm"`
	Fingerprint          string                          `json:"fingerprint"`
	ParticipantPublicKey string                          `json:"participant_public_key"`
	Product              scopedObservationTargetBinding  `json:"product"`
	Organisation         scopedObservationTargetBinding  `json:"organisation"`
	Decision             *scopedObservationTargetBinding `json:"decision,omitempty"`
}

type scopedObservationTargetBinding struct {
	TargetLedger      string   `json:"target_ledger"`
	CredentialID      string   `json:"credential_id"`
	ConnectionID      string   `json:"connection_id"`
	GrantID           string   `json:"grant_id"`
	Scopes            []string `json:"scopes"`
	TargetResource    string   `json:"target_resource"`
	PolicyVersion     string   `json:"policy_version"`
	Purpose           string   `json:"purpose,omitempty"`
	AllowedResources  []string `json:"allowed_resources,omitempty"`
	AllowedIncrements []string `json:"allowed_increments,omitempty"`
}

func validScopedObservationParticipantID(id string) bool {
	if id == "" || len(id) > 200 || strings.TrimSpace(id) != id {
		return false
	}
	for _, reserved := range []string{"grant:", "credential:", "connection:", "binding:", "link:", "plan:", "op:", "material:"} {
		if strings.HasPrefix(id, reserved) {
			return false
		}
	}
	namespace := strings.IndexByte(id, ':')
	if namespace <= 0 || namespace == len(id)-1 {
		return false
	}
	for _, value := range id {
		if value <= ' ' || value == 0x7f || value == '*' {
			return false
		}
	}
	return true
}

func validScopedObservationText(value string, maximum int) bool {
	return value != "" && len(value) <= maximum && strings.TrimSpace(value) == value && value != "*"
}

func validateScopedObservationParticipantRequest(request scopedObservationParticipantRequest) (scopedObservationParticipantRequest, auth.ParticipantKey, error) {
	var empty auth.ParticipantKey
	if !scopedObservationAttempt.MatchString(request.Attempt) || !validScopedObservationParticipantID(request.Participant) || !scopedObservationManagerID.MatchString(request.ProductManager) || !scopedObservationManagerID.MatchString(request.OrganisationManager) || request.ProductManager == request.OrganisationManager || !validScopedObservationText(request.ProductRoot, 512) || !validScopedObservationText(request.OrganisationEntity, 512) || !validScopedObservationText(request.Purpose, 256) || request.Days < 1 || request.Days > 30 {
		return request, empty, fmt.Errorf("invalid scoped observation participant request")
	}
	if request.DecisionID != "" || request.DecisionPurpose != "" || request.DecisionManager != "" {
		if !validScopedObservationText(request.DecisionID, 512) || !validScopedObservationText(request.DecisionPurpose, 256) || !scopedObservationManagerID.MatchString(request.DecisionManager) || request.DecisionManager == request.ProductManager || request.DecisionManager == request.OrganisationManager {
			return request, empty, fmt.Errorf("invalid scoped observation Decision request")
		}
	}
	if request.Title == "" {
		request.Title = "Participant"
	}
	if len(request.Title) > 512 || strings.TrimSpace(request.Title) != request.Title {
		return request, empty, fmt.Errorf("invalid participant title")
	}
	raw, err := base64.StdEncoding.DecodeString(request.ParticipantPublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(raw) != request.ParticipantPublicKey {
		return request, empty, fmt.Errorf("invalid participant public key")
	}
	key, err := auth.NormalizeParticipantPublicKey(auth.ParticipantAlgorithmEd25519, raw)
	if err != nil {
		return request, empty, fmt.Errorf("invalid participant public key")
	}
	return request, key, nil
}

func scopedObservationParticipantIDs(attempt string) (productGrant, organisationGrant, productConnection, organisationConnection, productCredential, organisationCredential string) {
	return "grant:observe-product-" + attempt,
		"grant:observe-entity-" + attempt,
		"connection:observe-product-" + attempt,
		"connection:observe-entity-" + attempt,
		"credential:observe-product-" + attempt,
		"credential:observe-entity-" + attempt
}

func scopedObservationDecisionEnabled(request scopedObservationParticipantRequest) bool {
	return request.DecisionID != "" && request.DecisionPurpose != "" && request.DecisionManager != ""
}

func scopedObservationDecisionParticipantIDs(attempt string) (grant, connection, credential string) {
	return "grant:observe-decision-" + attempt,
		"connection:observe-decision-" + attempt,
		"credential:observe-decision-" + attempt
}

func rawScopedJSON(value interface{}) json.RawMessage {
	encoded, _ := json.Marshal(value)
	return encoded
}

func scopedObservationParticipantStep(request scopedObservationParticipantRequest, tenant string) setupStep {
	meta := map[string]interface{}{
		"kind":               "participant",
		"tenant":             tenant,
		"status":             "active",
		"granting_authority": request.ProductManager,
		"recorded_by":        "person:owner",
	}
	return setupStep{
		ID:           request.Participant,
		Endpoint:     "/v1/administration/participants",
		ManagerGrant: request.ProductManager,
		Payload: rawScopedJSON(map[string]interface{}{
			"manager_grant": request.ProductManager,
			"target_ledger": "product",
			"action":        "create",
			"participant":   map[string]interface{}{"id": request.Participant, "title": request.Title},
		}),
		Changes: []setupChange{{Kind: domain.ChangeCreateNode, NodeID: request.Participant, Title: request.Title, Meta: meta}},
	}
}

func scopedObservationGrantStep(id, subject, manager, ledger, permission, policy, resource, purpose string, allowedResources, allowedIncrements []string, from, until time.Time) setupStep {
	grant := map[string]interface{}{
		"id":              id,
		"subject":         subject,
		"permission":      permission,
		"target_ledger":   ledger,
		"effective_from":  from.UTC(),
		"effective_until": until.UTC(),
		"target_resource": resource,
		"purpose":         purpose,
		"policy_version":  policy,
	}
	expected := map[string]interface{}{
		"kind":            "authority-grant",
		"subject":         subject,
		"permission":      permission,
		"target_ledger":   ledger,
		"target_resource": resource,
		"purpose":         purpose,
		"policy_version":  policy,
		"status":          "active",
		"effective_from":  from.UTC().Format(time.RFC3339Nano),
		"effective_until": until.UTC().Format(time.RFC3339Nano),
	}
	if permission == "observe-product" {
		grant["allowed_resources"] = allowedResources
		grant["allowed_increments"] = allowedIncrements
		expected["allowed_resources"] = interfaces(allowedResources)
		expected["allowed_increments"] = interfaces(allowedIncrements)
	}
	return setupStep{ID: id, Endpoint: "/v1/administration/grants", ManagerGrant: manager, Payload: rawScopedJSON(map[string]interface{}{"manager_grant": manager, "action": "create", "grant": grant}), Expected: expected}
}

func scopedObservationConnectionStep(id, manager, ledger, participant, purpose string, from, until time.Time) setupStep {
	linkID := "link:connection:" + strings.TrimPrefix(id, "connection:")
	meta := map[string]interface{}{
		"kind":                 "trusted-connection",
		"tenant":               "",
		"participant":          participant,
		"target_ledger":        ledger,
		"purpose":              purpose,
		"actions":              []interface{}{"read"},
		"effective_from":       from.UTC().Format(time.RFC3339Nano),
		"effective_until":      until.UTC().Format(time.RFC3339Nano),
		"status":               "active",
		"management_authority": manager,
		"recorded_by":          "person:owner",
	}
	return setupStep{
		ID:           id,
		Endpoint:     "/v1/administration/connections",
		ManagerGrant: manager,
		Payload: rawScopedJSON(map[string]interface{}{
			"manager_grant": manager,
			"action":        "issue",
			"connection": map[string]interface{}{
				"id":              id,
				"participant":     participant,
				"target_ledger":   ledger,
				"purpose":         purpose,
				"actions":         []string{"read"},
				"effective_from":  from.UTC(),
				"effective_until": until.UTC(),
			},
		}),
		Changes: []setupChange{
			{Kind: domain.ChangeCreateNode, NodeID: id, Title: "Trusted Connection", Meta: meta},
			{Kind: domain.ChangeCreateLink, LinkID: linkID, FromNodeID: id, ToNodeID: participant, LinkType: "connects-participant", Meta: map[string]interface{}{"tenant": ""}},
		},
	}
}

func scopedObservationCredentialStep(id, manager, ledger, participant, issuer, audience string, scopes []string, key auth.ParticipantKey, public string, from, until time.Time) setupStep {
	credential := map[string]interface{}{
		"id":                          id,
		"subject":                     participant,
		"participant":                 participant,
		"issuer":                      issuer,
		"audience":                    audience,
		"scopes":                      scopes,
		"effective_from":              from.UTC(),
		"effective_until":             until.UTC(),
		"participant_public_key":      public,
		"participant_key_algorithm":   key.Algorithm,
		"participant_key_fingerprint": key.Fingerprint,
	}
	expected := map[string]interface{}{
		"kind":                        "participant-credential",
		"subject":                     participant,
		"participant":                 participant,
		"issuer":                      issuer,
		"audience":                    audience,
		"target_ledger":               ledger,
		"status":                      "active",
		"effective_from":              from.UTC().Format(time.RFC3339Nano),
		"effective_until":             until.UTC().Format(time.RFC3339Nano),
		"allowed_scopes":              interfaces(scopes),
		"participant_public_key":      public,
		"participant_key_algorithm":   key.Algorithm,
		"participant_key_fingerprint": key.Fingerprint,
	}
	return setupStep{ID: id, Endpoint: "/v1/administration/credentials", ManagerGrant: manager, Payload: rawScopedJSON(map[string]interface{}{"manager_grant": manager, "target_ledger": ledger, "action": "issue", "credential": credential}), Expected: expected}
}

func planScopedObservationEnrollment(request scopedObservationParticipantRequest, key auth.ParticipantKey, tenant, issuer, audience, service, fingerprint string, from, until time.Time) setupState {
	productGrant, organisationGrant, productConnection, organisationConnection, productCredential, organisationCredential := scopedObservationParticipantIDs(request.Attempt)
	productAllowedIncrements := []string{}
	if request.ProductContains {
		productAllowedIncrements = []string{"contains"}
	}
	productScopes := []string{"ledger.observe-product:product"}
	organisationScopes := []string{"ledger.observe-entity:organisation"}

	participantStep := scopedObservationParticipantStep(request, tenant)
	productGrantStep := scopedObservationGrantStep(productGrant, request.Participant, request.ProductManager, "product", "observe-product", governance.ProductSubtreeObservationPolicyVersion, request.ProductRoot, request.Purpose, []string{request.ProductRoot}, productAllowedIncrements, from, until)
	organisationGrantStep := scopedObservationGrantStep(organisationGrant, request.Participant, request.OrganisationManager, "organisation", "observe-entity", governance.OrganisationEntityObservationPolicyVersion, request.OrganisationEntity, request.Purpose, nil, nil, from, until)
	productConnectionStep := scopedObservationConnectionStep(productConnection, request.ProductManager, "product", request.Participant, request.Purpose, from, until)
	organisationConnectionStep := scopedObservationConnectionStep(organisationConnection, request.OrganisationManager, "organisation", request.Participant, request.Purpose, from, until)
	for index := range productConnectionStep.Changes {
		if productConnectionStep.Changes[index].Meta != nil {
			productConnectionStep.Changes[index].Meta["tenant"] = tenant
		}
	}
	for index := range organisationConnectionStep.Changes {
		if organisationConnectionStep.Changes[index].Meta != nil {
			organisationConnectionStep.Changes[index].Meta["tenant"] = tenant
		}
	}
	productCredentialStep := scopedObservationCredentialStep(productCredential, request.ProductManager, "product", request.Participant, issuer, audience, productScopes, key, request.ParticipantPublicKey, from, until)
	organisationCredentialStep := scopedObservationCredentialStep(organisationCredential, request.OrganisationManager, "organisation", request.Participant, issuer, audience, organisationScopes, key, request.ParticipantPublicKey, from, until)

	decisionEnabled := scopedObservationDecisionEnabled(request)
	var decisionGrantStep, decisionConnectionStep, decisionCredentialStep setupStep
	if decisionEnabled {
		decisionGrant, decisionConnection, decisionCredential := scopedObservationDecisionParticipantIDs(request.Attempt)
		decisionGrantStep = scopedObservationGrantStep(decisionGrant, request.Participant, request.DecisionManager, "decision", "observe-decision", governance.DecisionObservationPolicyVersion, request.DecisionID, request.DecisionPurpose, nil, nil, from, until)
		decisionConnectionStep = scopedObservationConnectionStep(decisionConnection, request.DecisionManager, "decision", request.Participant, request.DecisionPurpose, from, until)
		for index := range decisionConnectionStep.Changes {
			if decisionConnectionStep.Changes[index].Meta != nil {
				decisionConnectionStep.Changes[index].Meta["tenant"] = tenant
			}
		}
		decisionCredentialStep = scopedObservationCredentialStep(decisionCredential, request.DecisionManager, "decision", request.Participant, issuer, audience, []string{"ledger.observe-decision:decision"}, key, request.ParticipantPublicKey, from, until)
	}

	steps := []setupStep{participantStep, productGrantStep, organisationGrantStep}
	if decisionEnabled {
		steps = append(steps, decisionGrantStep)
	}
	steps = append(steps, productConnectionStep, organisationConnectionStep)
	if decisionEnabled {
		steps = append(steps, decisionConnectionStep)
	}
	steps = append(steps, productCredentialStep, organisationCredentialStep)
	if decisionEnabled {
		steps = append(steps, decisionCredentialStep)
	}

	return setupState{
		Service:                service,
		CertificateFingerprint: fingerprint,
		CredentialID:           productCredential,
		TokenFile:              "scoped-observation-binding-" + request.Attempt + ".json",
		Expires:                until.Unix(),
		Steps:                  steps,
	}
}

func scopedObservationEnrollmentWindow(state setupState) (time.Time, time.Time, bool) {
	if len(state.Steps) < 2 {
		return time.Time{}, time.Time{}, false
	}
	fromText, _ := state.Steps[1].Expected["effective_from"].(string)
	untilText, _ := state.Steps[1].Expected["effective_until"].(string)
	from, fromErr := time.Parse(time.RFC3339Nano, fromText)
	until, untilErr := time.Parse(time.RFC3339Nano, untilText)
	if fromErr != nil || untilErr != nil || !from.Before(until) {
		return time.Time{}, time.Time{}, false
	}
	return from, until, true
}

func setupStatePlanMatches(actual, planned setupState) bool {
	if actual.Service != planned.Service || actual.CertificateFingerprint != planned.CertificateFingerprint || actual.CredentialID != planned.CredentialID || actual.TokenFile != planned.TokenFile || actual.Expires != planned.Expires || len(actual.Steps) != len(planned.Steps) {
		return false
	}
	for index := range planned.Steps {
		left, right := actual.Steps[index], planned.Steps[index]
		if left.ID != right.ID || left.Endpoint != right.Endpoint || left.ManagerGrant != right.ManagerGrant || !scopedJSONEqual(left.Payload, right.Payload) || !reflect.DeepEqual(left.Expected, right.Expected) || !reflect.DeepEqual(left.Changes, right.Changes) || left.ChangeKind != right.ChangeKind {
			return false
		}
	}
	return true
}

func scopedJSONEqual(left, right json.RawMessage) bool {
	var leftValue, rightValue interface{}
	if json.Unmarshal(left, &leftValue) != nil || json.Unmarshal(right, &rightValue) != nil {
		return false
	}
	return reflect.DeepEqual(leftValue, rightValue)
}

func scopedObservationBindingFor(state setupState, request scopedObservationParticipantRequest, key auth.ParticipantKey, tenant, issuer, audience string) scopedObservationBinding {
	productGrant, organisationGrant, productConnection, organisationConnection, productCredential, organisationCredential := scopedObservationParticipantIDs(request.Attempt)
	var allowedIncrements []string
	if request.ProductContains {
		allowedIncrements = []string{"contains"}
	}
	binding := scopedObservationBinding{
		Version:              scopedObservationBindingVersion,
		Tenant:               tenant,
		Participant:          request.Participant,
		Subject:              request.Participant,
		Issuer:               issuer,
		Audience:             audience,
		Purpose:              request.Purpose,
		Expires:              state.Expires,
		Algorithm:            key.Algorithm,
		Fingerprint:          key.Fingerprint,
		ParticipantPublicKey: request.ParticipantPublicKey,
		Product: scopedObservationTargetBinding{
			TargetLedger:      "product",
			CredentialID:      productCredential,
			ConnectionID:      productConnection,
			GrantID:           productGrant,
			Scopes:            []string{"ledger.observe-product:product"},
			TargetResource:    request.ProductRoot,
			PolicyVersion:     governance.ProductSubtreeObservationPolicyVersion,
			AllowedResources:  []string{request.ProductRoot},
			AllowedIncrements: allowedIncrements,
		},
		Organisation: scopedObservationTargetBinding{
			TargetLedger:   "organisation",
			CredentialID:   organisationCredential,
			ConnectionID:   organisationConnection,
			GrantID:        organisationGrant,
			Scopes:         []string{"ledger.observe-entity:organisation"},
			TargetResource: request.OrganisationEntity,
			PolicyVersion:  governance.OrganisationEntityObservationPolicyVersion,
		},
	}
	if scopedObservationDecisionEnabled(request) {
		decisionGrant, decisionConnection, decisionCredential := scopedObservationDecisionParticipantIDs(request.Attempt)
		binding.Decision = &scopedObservationTargetBinding{
			TargetLedger:   "decision",
			CredentialID:   decisionCredential,
			ConnectionID:   decisionConnection,
			GrantID:        decisionGrant,
			Scopes:         []string{"ledger.observe-decision:decision"},
			TargetResource: request.DecisionID,
			PolicyVersion:  governance.DecisionObservationPolicyVersion,
			Purpose:        request.DecisionPurpose,
		}
	}
	return binding
}

func writeScopedObservationBinding(dir, name string, binding scopedObservationBinding) error {
	data, err := json.Marshal(binding)
	if err != nil {
		return fmt.Errorf("scoped observation binding unavailable")
	}
	path := filepath.Join(dir, name)
	if err = writeExclusive(path, data); os.IsExist(err) {
		info, statErr := os.Lstat(path)
		if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 8192 {
			return fmt.Errorf("scoped observation binding unavailable")
		}
		existing, readErr := os.ReadFile(path)
		if readErr != nil || !bytes.Equal(existing, data) {
			return fmt.Errorf("scoped observation binding conflicts")
		}
		return nil
	}
	return err
}

// setupScopedObservationParticipant enrols one participant with independently
// governed Product, Organisation and optional Decision disclosure authority.
// Every mutation is journalled before dispatch and reconciled from authoritative
// records after an uncertain response; no Ledger-wide or execution authority is
// issued.
func setupScopedObservationParticipant(ctx context.Context, dir, service, cert, fingerprint string, request scopedObservationParticipantRequest, key ed25519.PrivateKey, now time.Time) (setupState, error) {
	var empty setupState
	if !localService(service) {
		return empty, fmt.Errorf("invalid scoped observation service")
	}
	request, participantKey, err := validateScopedObservationParticipantRequest(request)
	if err != nil {
		return empty, err
	}
	tenant, issuer, audience := ownerProfile(dir)
	if tenant == "" {
		return empty, fmt.Errorf("Garden identity unavailable")
	}
	stateName := "scoped-observation-" + request.Attempt + ".json"
	bindingName := "scoped-observation-binding-" + request.Attempt + ".json"
	revocationName := "scoped-observation-revocation-" + request.Attempt + ".json"
	if _, statErr := os.Lstat(filepath.Join(dir, revocationName)); statErr == nil {
		return empty, fmt.Errorf("scoped observation participant was revoked; no re-enrolment")
	} else if !os.IsNotExist(statErr) {
		return empty, fmt.Errorf("scoped observation revocation journal unavailable")
	}
	state, err := loadNamedSetup(dir, stateName)
	if os.IsNotExist(err) {
		from, until := participantValidity(tenant, now, request.Days)
		state = planScopedObservationEnrollment(request, participantKey, tenant, issuer, audience, service, fingerprint, from, until)
		if err = saveNamedSetup(dir, stateName, state, true); err != nil {
			return empty, fmt.Errorf("scoped observation enrolment state could not be preserved")
		}
	} else if err != nil {
		return empty, err
	}
	expectedSteps := 7
	if scopedObservationDecisionEnabled(request) {
		expectedSteps = 10
	}
	from, until, ok := scopedObservationEnrollmentWindow(state)
	if !ok || state.CertificateFingerprint != fingerprint || state.TokenFile != bindingName || len(state.Steps) != expectedSteps || state.Expires != until.Unix() {
		return empty, fmt.Errorf("scoped observation enrolment conflicts")
	}
	if state.Service != service {
		return empty, fmt.Errorf("scoped observation service changed; preserve journal")
	}
	planned := planScopedObservationEnrollment(request, participantKey, tenant, issuer, audience, service, fingerprint, from, until)
	if !setupStatePlanMatches(state, planned) {
		return empty, fmt.Errorf("scoped observation enrolment conflicts; preserve journal")
	}
	if state.Expires <= now.Unix() {
		if err = reconcileSetupMode(ctx, dir, stateName, service, cert, key, now, &state, false); err != nil {
			return empty, err
		}
		return empty, fmt.Errorf("scoped observation enrolment expired; attempted effects inspected and retained; no new effects dispatched")
	}
	if err = reconcileSetup(ctx, dir, stateName, service, cert, key, now, &state); err != nil {
		return empty, err
	}
	binding := scopedObservationBindingFor(state, request, participantKey, tenant, issuer, audience)
	if err = writeScopedObservationBinding(dir, bindingName, binding); err != nil {
		return empty, err
	}
	return state, nil
}

func cloneScopedMeta(source map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{}, len(source)+1)
	for key, value := range source {
		result[key] = value
	}
	return result
}

func scopedObservationExpectedString(expected map[string]interface{}, key string) (string, bool) {
	value, ok := expected[key].(string)
	return value, ok && value != ""
}

func scopedObservationExpectedStrings(expected map[string]interface{}, key string) ([]string, bool) {
	if value, present := expected[key]; present {
		values, ok := value.([]interface{})
		if !ok {
			return nil, false
		}
		result := make([]string, 0, len(values))
		for _, item := range values {
			text, ok := item.(string)
			if !ok {
				return nil, false
			}
			result = append(result, text)
		}
		return result, true
	}
	return nil, true
}

func scopedObservationRevocationPlan(enrolment setupState, request scopedObservationRevocationRequest, service, fingerprint string) (setupState, error) {
	var empty setupState
	stepCount := len(enrolment.Steps)
	decisionEnabled := stepCount == 10
	if !scopedObservationAttempt.MatchString(request.Attempt) || !validScopedObservationParticipantID(request.Participant) || enrolment.Service != service || enrolment.CertificateFingerprint != fingerprint || (stepCount != 7 && !decisionEnabled) {
		return empty, fmt.Errorf("scoped observation enrolment unavailable")
	}
	productGrantID, organisationGrantID, productConnectionID, organisationConnectionID, productCredentialID, organisationCredentialID := scopedObservationParticipantIDs(request.Attempt)
	if enrolment.CredentialID != productCredentialID {
		return empty, fmt.Errorf("scoped observation enrolment conflicts")
	}
	for _, step := range enrolment.Steps {
		if !step.Confirmed || step.ID == "" || step.ManagerGrant == "" {
			return empty, fmt.Errorf("scoped observation enrolment incomplete")
		}
	}
	participantStep, productGrantStep, organisationGrantStep := enrolment.Steps[0], enrolment.Steps[1], enrolment.Steps[2]
	productConnectionIndex := 3
	var decisionGrantStep, decisionConnectionStep, decisionCredentialStep setupStep
	if decisionEnabled {
		decisionGrantStep = enrolment.Steps[3]
		productConnectionIndex = 4
	}
	productConnectionStep, organisationConnectionStep := enrolment.Steps[productConnectionIndex], enrolment.Steps[productConnectionIndex+1]
	productCredentialIndex := productConnectionIndex + 2
	if decisionEnabled {
		decisionConnectionStep = enrolment.Steps[productCredentialIndex]
		productCredentialIndex++
	}
	productCredentialStep, organisationCredentialStep := enrolment.Steps[productCredentialIndex], enrolment.Steps[productCredentialIndex+1]
	if decisionEnabled {
		decisionCredentialStep = enrolment.Steps[productCredentialIndex+2]
	}
	if participantStep.ID != request.Participant || participantStep.Endpoint != "/v1/administration/participants" || !setupParticipantChangesValid(participantStep.Changes) || participantStep.Changes[0].Kind != domain.ChangeCreateNode {
		return empty, fmt.Errorf("scoped observation participant enrolment conflicts")
	}
	participantManager, ok := participantStep.Changes[0].Meta["granting_authority"].(string)
	if !ok || participantManager != participantStep.ManagerGrant || !scopedObservationManagerID.MatchString(participantManager) {
		return empty, fmt.Errorf("scoped observation participant authority conflicts")
	}
	if productGrantStep.ID != productGrantID || productGrantStep.Endpoint != "/v1/administration/grants" || productGrantStep.ManagerGrant != participantManager {
		return empty, fmt.Errorf("scoped observation Product grant conflicts")
	}
	if productGrantStep.Expected["permission"] != "observe-product" || productGrantStep.Expected["target_ledger"] != "product" || productGrantStep.Expected["policy_version"] != governance.ProductSubtreeObservationPolicyVersion || productGrantStep.Expected["subject"] != request.Participant || productGrantStep.Expected["status"] != "active" {
		return empty, fmt.Errorf("scoped observation Product grant conflicts")
	}
	productRoot, ok := scopedObservationExpectedString(productGrantStep.Expected, "target_resource")
	if !ok {
		return empty, fmt.Errorf("scoped observation Product root unavailable")
	}
	productPurpose, ok := scopedObservationExpectedString(productGrantStep.Expected, "purpose")
	if !ok {
		return empty, fmt.Errorf("scoped observation Product purpose unavailable")
	}
	productResources, ok := scopedObservationExpectedStrings(productGrantStep.Expected, "allowed_resources")
	if !ok || len(productResources) != 1 || productResources[0] != productRoot {
		return empty, fmt.Errorf("scoped observation Product root conflicts")
	}
	productIncrements, ok := scopedObservationExpectedStrings(productGrantStep.Expected, "allowed_increments")
	if !ok || len(productIncrements) > 1 || (len(productIncrements) == 1 && productIncrements[0] != "contains") {
		return empty, fmt.Errorf("scoped observation Product traversal conflicts")
	}
	if organisationGrantStep.ID != organisationGrantID || organisationGrantStep.Endpoint != "/v1/administration/grants" || !scopedObservationManagerID.MatchString(organisationGrantStep.ManagerGrant) {
		return empty, fmt.Errorf("scoped observation Organisation grant conflicts")
	}
	if organisationGrantStep.ManagerGrant == participantManager {
		return empty, fmt.Errorf("scoped observation disclosure authority conflicts")
	}
	if organisationGrantStep.Expected["permission"] != "observe-entity" || organisationGrantStep.Expected["target_ledger"] != "organisation" || organisationGrantStep.Expected["policy_version"] != governance.OrganisationEntityObservationPolicyVersion || organisationGrantStep.Expected["subject"] != request.Participant || organisationGrantStep.Expected["status"] != "active" {
		return empty, fmt.Errorf("scoped observation Organisation grant conflicts")
	}
	organisationPurpose, ok := scopedObservationExpectedString(organisationGrantStep.Expected, "purpose")
	if !ok {
		return empty, fmt.Errorf("scoped observation Organisation purpose unavailable")
	}
	if _, present := organisationGrantStep.Expected["allowed_resources"]; present {
		return empty, fmt.Errorf("scoped observation Organisation grant conflicts")
	}
	if _, present := organisationGrantStep.Expected["allowed_increments"]; present {
		return empty, fmt.Errorf("scoped observation Organisation grant conflicts")
	}
	decisionManager := ""
	decisionPurpose := ""
	var decisionGrantID, decisionConnectionID, decisionCredentialID string
	if decisionEnabled {
		decisionGrantID, decisionConnectionID, decisionCredentialID = scopedObservationDecisionParticipantIDs(request.Attempt)
		if decisionGrantStep.ID != decisionGrantID || decisionGrantStep.Endpoint != "/v1/administration/grants" || !scopedObservationManagerID.MatchString(decisionGrantStep.ManagerGrant) {
			return empty, fmt.Errorf("scoped observation Decision grant conflicts")
		}
		if decisionGrantStep.ManagerGrant == participantManager || decisionGrantStep.ManagerGrant == organisationGrantStep.ManagerGrant {
			return empty, fmt.Errorf("scoped observation Decision disclosure authority conflicts")
		}
		decisionManager = decisionGrantStep.ManagerGrant
		if decisionGrantStep.Expected["permission"] != "observe-decision" || decisionGrantStep.Expected["target_ledger"] != "decision" || decisionGrantStep.Expected["policy_version"] != governance.DecisionObservationPolicyVersion || decisionGrantStep.Expected["subject"] != request.Participant || decisionGrantStep.Expected["status"] != "active" {
			return empty, fmt.Errorf("scoped observation Decision grant conflicts")
		}
		if _, ok := scopedObservationExpectedString(decisionGrantStep.Expected, "target_resource"); !ok {
			return empty, fmt.Errorf("scoped observation Decision resource unavailable")
		}
		var ok bool
		decisionPurpose, ok = scopedObservationExpectedString(decisionGrantStep.Expected, "purpose")
		if !ok {
			return empty, fmt.Errorf("scoped observation Decision purpose unavailable")
		}
		for _, field := range []string{"allowed_resources", "allowed_increments", "description_edits"} {
			if _, present := decisionGrantStep.Expected[field]; present {
				return empty, fmt.Errorf("scoped observation Decision grant conflicts")
			}
		}
	}
	type connectionCheck struct {
		step                         setupStep
		id, ledger, manager, purpose string
	}
	connectionChecks := []connectionCheck{
		{productConnectionStep, productConnectionID, "product", participantManager, productPurpose},
		{organisationConnectionStep, organisationConnectionID, "organisation", organisationGrantStep.ManagerGrant, organisationPurpose},
	}
	if decisionEnabled {
		connectionChecks = append(connectionChecks, connectionCheck{decisionConnectionStep, decisionConnectionID, "decision", decisionManager, decisionPurpose})
	}
	for _, check := range connectionChecks {
		if check.step.ID != check.id || check.step.Endpoint != "/v1/administration/connections" || check.step.ManagerGrant != check.manager || !setupConnectionChangesValid(check.step.Changes) || check.step.Changes[0].Kind != domain.ChangeCreateNode {
			return empty, fmt.Errorf("scoped observation connection conflicts")
		}
		meta := check.step.Changes[0].Meta
		actions, ok := meta["actions"].([]interface{})
		if !ok || len(actions) != 1 || actions[0] != "read" || meta["participant"] != request.Participant || meta["target_ledger"] != check.ledger || meta["purpose"] != check.purpose || meta["management_authority"] != check.manager {
			return empty, fmt.Errorf("scoped observation connection scope conflicts")
		}
	}
	type credentialCheck struct {
		step                       setupStep
		id, ledger, manager, scope string
	}
	credentialChecks := []credentialCheck{
		{productCredentialStep, productCredentialID, "product", participantManager, "ledger.observe-product:product"},
		{organisationCredentialStep, organisationCredentialID, "organisation", organisationGrantStep.ManagerGrant, "ledger.observe-entity:organisation"},
	}
	if decisionEnabled {
		credentialChecks = append(credentialChecks, credentialCheck{decisionCredentialStep, decisionCredentialID, "decision", decisionManager, "ledger.observe-decision:decision"})
	}
	for _, check := range credentialChecks {
		if check.step.ID != check.id || check.step.Endpoint != "/v1/administration/credentials" || check.step.ManagerGrant != check.manager || check.step.Expected["participant"] != request.Participant || check.step.Expected["subject"] != request.Participant || check.step.Expected["target_ledger"] != check.ledger || check.step.Expected["status"] != "active" {
			return empty, fmt.Errorf("scoped observation credential conflicts")
		}
		scopes, ok := scopedObservationExpectedStrings(check.step.Expected, "allowed_scopes")
		if !ok || len(scopes) != 1 || scopes[0] != check.scope {
			return empty, fmt.Errorf("scoped observation credential scope conflicts")
		}
	}

	credentialRevocation := func(original setupStep, manager, target string) setupStep {
		expected := cloneScopedMeta(original.Expected)
		expected["status"] = "revoked"
		expected["revoked_by"] = "person:owner"
		expected["management_authority"] = manager
		return setupStep{ID: original.ID, Endpoint: "/v1/administration/credentials", ManagerGrant: manager, Payload: rawScopedJSON(map[string]interface{}{"manager_grant": manager, "target_ledger": target, "action": "revoke", "credential": map[string]interface{}{"id": original.ID}}), Expected: expected, ChangeKind: domain.ChangeAmendNode}
	}
	grantRevocation := func(original setupStep, manager, target string) setupStep {
		expected := cloneScopedMeta(original.Expected)
		expected["status"] = "revoked"
		expected["amended_by"] = "person:owner"
		expected["management_authority"] = manager
		return setupStep{ID: original.ID, Endpoint: "/v1/administration/grants", ManagerGrant: manager, Payload: rawScopedJSON(map[string]interface{}{"manager_grant": manager, "action": "revoke", "grant": map[string]interface{}{"id": original.ID, "target_ledger": target}}), Expected: expected, ChangeKind: domain.ChangeAmendNode}
	}
	connectionRevocation := func(original setupStep, manager, target string) setupStep {
		var nodeChange, linkChange setupChange
		for _, change := range original.Changes {
			switch change.Kind {
			case domain.ChangeCreateNode:
				nodeChange = change
			case domain.ChangeCreateLink:
				linkChange = change
			}
		}
		meta := cloneScopedMeta(nodeChange.Meta)
		meta["status"] = "revoked"
		return setupStep{ID: original.ID, Endpoint: "/v1/administration/connections", ManagerGrant: manager, Payload: rawScopedJSON(map[string]interface{}{"manager_grant": manager, "action": "revoke", "connection": map[string]interface{}{"id": original.ID, "target_ledger": target}}), Changes: []setupChange{{Kind: domain.ChangeAmendNode, NodeID: nodeChange.NodeID, Title: nodeChange.Title, Meta: meta, Revoked: true}, {Kind: domain.ChangeRetireLink, LinkID: linkChange.LinkID}}}
	}
	participantMeta := cloneScopedMeta(participantStep.Changes[0].Meta)
	participantMeta["status"] = "revoked"
	participantMeta["management_authority"] = participantManager
	participantRevocation := setupStep{
		ID:           request.Participant,
		Endpoint:     "/v1/administration/participants",
		ManagerGrant: participantManager,
		Payload:      rawScopedJSON(map[string]interface{}{"manager_grant": participantManager, "target_ledger": "product", "action": "revoke", "participant": map[string]interface{}{"id": request.Participant}}),
		Changes:      []setupChange{{Kind: domain.ChangeAmendNode, NodeID: request.Participant, Title: participantStep.Changes[0].Title, Meta: participantMeta, Revoked: true}},
	}

	steps := []setupStep{
		credentialRevocation(productCredentialStep, participantManager, "product"),
		credentialRevocation(organisationCredentialStep, organisationGrantStep.ManagerGrant, "organisation"),
	}
	if decisionEnabled {
		steps = append(steps, credentialRevocation(decisionCredentialStep, decisionManager, "decision"))
	}
	steps = append(steps,
		connectionRevocation(productConnectionStep, participantManager, "product"),
		connectionRevocation(organisationConnectionStep, organisationGrantStep.ManagerGrant, "organisation"),
	)
	if decisionEnabled {
		steps = append(steps, connectionRevocation(decisionConnectionStep, decisionManager, "decision"))
	}
	steps = append(steps,
		grantRevocation(productGrantStep, participantManager, "product"),
		grantRevocation(organisationGrantStep, organisationGrantStep.ManagerGrant, "organisation"),
	)
	if decisionEnabled {
		steps = append(steps, grantRevocation(decisionGrantStep, decisionManager, "decision"))
	}
	steps = append(steps, participantRevocation)

	return setupState{
		Service:                service,
		CertificateFingerprint: fingerprint,
		CredentialID:           enrolment.CredentialID,
		Expires:                enrolment.Expires,
		Steps:                  steps,
	}, nil
}

// revokeScopedObservationParticipant removes the exact credentials, read-only
// connections, scoped grants and participant node created by one enrolment.
// Each attempted revocation is journalled and reconciled; re-enrolment of the
// same attempt is refused once this journal exists.
func revokeScopedObservationParticipant(ctx context.Context, dir, service, cert, fingerprint string, request scopedObservationRevocationRequest, key ed25519.PrivateKey, now time.Time) error {
	if !localService(service) || !scopedObservationAttempt.MatchString(request.Attempt) || !validScopedObservationParticipantID(request.Participant) {
		return fmt.Errorf("invalid scoped observation revocation")
	}
	enrolmentName := "scoped-observation-" + request.Attempt + ".json"
	revocationName := "scoped-observation-revocation-" + request.Attempt + ".json"
	enrolment, err := loadNamedSetup(dir, enrolmentName)
	if err != nil {
		return fmt.Errorf("scoped observation enrolment unavailable")
	}
	planned, err := scopedObservationRevocationPlan(enrolment, request, service, fingerprint)
	if err != nil {
		return err
	}
	state, err := loadNamedSetup(dir, revocationName)
	if os.IsNotExist(err) {
		if err = saveNamedSetup(dir, revocationName, planned, true); err != nil {
			return fmt.Errorf("scoped observation revocation state could not be preserved")
		}
		state = planned
	} else if err != nil {
		return err
	}
	if !setupStatePlanMatches(state, planned) {
		return fmt.Errorf("scoped observation revocation conflicts; preserve journal")
	}
	if state.Service != service {
		return fmt.Errorf("scoped observation service changed before dispatch; preserve journal")
	}
	return reconcileSetup(ctx, dir, revocationName, service, cert, key, now, &state)
}
