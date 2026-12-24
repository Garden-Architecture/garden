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
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/decisionledger"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/foundation"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/materialblob"
	"garden.local/architecture/internal/organisationledger"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
)

const acceptanceParticipantDriver = `
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const required = (name) => {
  const value = process.env[name];
  if (!value) throw new Error(name + ' required');
  return value;
};
const emit = (value) => new Promise((resolve, reject) => {
  process.stdout.write(JSON.stringify(value), (error) => error ? reject(error) : resolve());
});
const dist = required('ACCEPTANCE_REGISTRY_DIST');
const load = (relative) => import(pathToFileURL(join(dist, relative)).href);
const { readScopedObservationBinding } = await load('domains/product/scoped-observation-cli.js');
const { credentialProvider } = await load('domains/product/credential.js');
const { ScopedObservationRuntime } = await load('domains/product/scoped-observation-runtime.js');
const { ScopedOrganisationObservationRuntime } = await load('domains/organisation/scoped-observation-runtime.js');
const { ScopedDecisionObservationRuntime } = await load('domains/decision/scoped-observation-runtime.js');
const { acquireContributionContext } = await load('domains/product/scoped-contribution-context.js');
const { LocalInterests } = await load('core/runtime-store/interests.js');

const stage = required('ACCEPTANCE_STAGE');
const persona = required('ACCEPTANCE_PERSONA');
const bindingPath = required('ACCEPTANCE_BINDING');
const binding = await readScopedObservationBinding(bindingPath);
if (binding.tenant !== required('ACCEPTANCE_TENANT')) throw new Error('participant tenant mismatch');
const participant = binding.participant;
const stateDir = required('ACCEPTANCE_STATE_DIR');
await mkdir(stateDir, { recursive: true, mode: 0o700 });
const interests = new LocalInterests(stateDir, participant);
const sortInterests = (entries) => [...entries].sort((left, right) => left.id.localeCompare(right.id));
const activeInterests = async () => sortInterests(await interests.active(new Date()));
const sentinelId = 'acceptance-sentinel:' + persona;

if (stage === 'release') {
  const before = await activeInterests();
  for (const entry of before) {
    if (entry.id !== sentinelId) await interests.release(entry.id);
  }
  const after = await activeInterests();
  await emit({ stage, persona, participant, pid: process.pid, sentinelId, interestsBeforeRelease: before, interestsAfterRelease: after });
} else if (stage === 'inspect') {
  await emit({ stage, persona, participant, pid: process.pid, activeInterests: await activeInterests() });
} else {
  const credentialEnv = {
    GARDEN_PARTICIPANT_BINDING: bindingPath,
    GARDEN_PARTICIPANT_KEY: required('ACCEPTANCE_KEY'),
    GARDEN_PARTICIPANT_PROOF_COMMAND: required('ACCEPTANCE_PROOF_COMMAND'),
  };
  const productOrigin = new URL(required('ACCEPTANCE_PRODUCT_API')).origin;
  const organisationOrigin = new URL(required('ACCEPTANCE_ORGANISATION_API')).origin;
  const decisionOrigin = new URL(required('ACCEPTANCE_DECISION_API')).origin;
  const origins = { product: productOrigin, organisation: organisationOrigin, decision: decisionOrigin };
  const authenticatedFetch = (target, base) => {
    const proof = credentialProvider(credentialEnv, base, target);
    return async (input, init) => {
      const headers = new Headers(init?.headers);
      headers.set('Authorization', 'Bearer ' + await proof());
      return fetch(input, { ...(init || {}), headers });
    };
  };

  if (process.env.ACCEPTANCE_SENTINEL === '1') {
    await interests.put({
      id: sentinelId,
      tenant: binding.tenant,
      ledger: 'product',
      root: 'product:unrelated',
      relationship: 'self',
      purpose: binding.purpose,
      reason: 'software',
      expiresAt: new Date(binding.expires * 1000).toISOString(),
    });
  }
  if (process.env.ACCEPTANCE_BARRIER_DIR) {
    const barrierDir = process.env.ACCEPTANCE_BARRIER_DIR;
    const other = required('ACCEPTANCE_OTHER_PERSONA');
    await mkdir(barrierDir, { recursive: true, mode: 0o700 });
    await writeFile(join(barrierDir, persona + '.ready'), 'ready', { flag: 'wx', mode: 0o600 });
    const deadline = Date.now() + 20000;
    for (;;) {
      try {
        await readFile(join(barrierDir, other + '.ready'));
        break;
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error;
      }
      if (Date.now() > deadline) throw new Error('participant barrier timed out');
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  }

  const startedAt = Date.now();
  const activeBefore = await activeInterests();
  const expiresAt = new Date(Math.min(Date.now() + 10 * 60_000, (binding.expires - 60) * 1000));
  if (!Number.isFinite(expiresAt.getTime()) || expiresAt.getTime() <= Date.now()) throw new Error('binding expired');
  if (!binding.decision) throw new Error('Decision binding required');

  const baseProductConfig = {
    tenant: binding.tenant,
    product: binding.product.target_resource,
    participant: binding.participant,
    purpose: binding.purpose,
    authority: binding.product.grant_id,
    expectedPolicy: binding.product.policy_version,
    connection: binding.product.connection_id,
    origin: productOrigin,
  };
  const extraGoalGrant = process.env.ACCEPTANCE_EXTRA_GOAL_GRANT || '';
  const materialProductConfig = { ...baseProductConfig, authority: extraGoalGrant || binding.product.grant_id };
  const product = new ScopedObservationRuntime(baseProductConfig, interests, authenticatedFetch('product', productOrigin));
  const materialProduct = new ScopedObservationRuntime(materialProductConfig, interests, authenticatedFetch('product', productOrigin));
  const organisation = new ScopedOrganisationObservationRuntime({
    tenant: binding.tenant,
    participant: binding.participant,
    purpose: binding.purpose,
    authority: binding.organisation.grant_id,
    expectedPolicy: binding.organisation.policy_version,
    connection: binding.organisation.connection_id,
    origin: organisationOrigin,
  }, interests, authenticatedFetch('organisation', organisationOrigin));
  const decisionConfig = {
    tenant: binding.tenant,
    participant: binding.participant,
    purpose: binding.decision.purpose,
    authority: binding.decision.grant_id,
    expectedPolicy: binding.decision.policy_version,
    connection: binding.decision.connection_id,
    origin: decisionOrigin,
  };
  const decision = new ScopedDecisionObservationRuntime(decisionConfig, interests, authenticatedFetch('decision', decisionOrigin));
  const wrongProduct = new ScopedObservationRuntime({ ...baseProductConfig, purpose: binding.purpose + '-wrong' }, interests, authenticatedFetch('product', productOrigin));
  const missingGrant = new ScopedObservationRuntime({ ...baseProductConfig, authority: 'grant:acceptance-missing-' + persona }, interests, authenticatedFetch('product', productOrigin));
  const productWithDecisionGrant = new ScopedObservationRuntime({ ...baseProductConfig, authority: binding.decision.grant_id }, interests, authenticatedFetch('product', productOrigin));
  const extra = extraGoalGrant ? new ScopedObservationRuntime({ ...baseProductConfig, authority: extraGoalGrant }, interests, authenticatedFetch('product', productOrigin)) : null;
  const wrongDecision = new ScopedDecisionObservationRuntime({ ...decisionConfig, purpose: binding.decision.purpose + '-wrong' }, interests, authenticatedFetch('decision', decisionOrigin));
  const decisionWithProductGrant = new ScopedDecisionObservationRuntime({ ...decisionConfig, authority: binding.product.grant_id }, interests, authenticatedFetch('decision', decisionOrigin));

  const observations = {};
  observations.productRoot = await product.acquire(binding.product.target_resource, expiresAt);
  observations.productGoalReview = await product.acquire('goal:review', expiresAt);
  observations.productGoalPrivate = await product.acquire('goal:review-private', expiresAt);
  observations.productOther = await product.acquire('product:other', expiresAt);
  observations.productWrongPurpose = await wrongProduct.acquire(binding.product.target_resource, expiresAt);
  observations.productMissingGrant = await missingGrant.acquire(binding.product.target_resource, expiresAt);
  observations.productWithDecisionGrant = await productWithDecisionGrant.acquire(binding.product.target_resource, expiresAt);
  if (extra) {
    observations.productExtraGoal = await extra.acquire('goal:review', expiresAt);
    observations.productExtraPrivate = await extra.acquire('goal:review-private', expiresAt);
    observations.productExtraOther = await extra.acquire('product:other', expiresAt);
  }
  observations.organisationShared = await organisation.acquire('goal:organisation-review', expiresAt);
  observations.organisationHidden = await organisation.acquire('goal:organisation-hidden', expiresAt);
  observations.decisionShared = await decision.acquire('decision:shared', expiresAt);
  observations.decisionHidden = await decision.acquire('decision:hidden', expiresAt);
  observations.decisionWrongPurpose = await wrongDecision.acquire('decision:shared', expiresAt);
  observations.decisionWithProductGrant = await decisionWithProductGrant.acquire('decision:shared', expiresAt);

  const materials = {};
  const materialNode = process.env.ACCEPTANCE_MATERIAL_NODE || '';
  const materialID = process.env.ACCEPTANCE_MATERIAL_ID || '';
  const metadataGrant = process.env.ACCEPTANCE_MATERIAL_METADATA_GRANT || '';
  const contentGrant = process.env.ACCEPTANCE_MATERIAL_CONTENT_GRANT || '';
  if (materialNode && materialID && metadataGrant) {
    materials.metadata = await materialProduct.acquireMaterial(materialNode, materialID, metadataGrant, 'garden.product.material-metadata.v1');
    materials.contentWithMetadataAuthority = await materialProduct.acquireMaterialContent(materialNode, materialID, metadataGrant, 'garden.product.material-content.v1');
    const crossScope = new ScopedObservationRuntime(materialProductConfig, interests, authenticatedFetch('decision', productOrigin));
    materials.crossScopeDecisionCredential = await crossScope.acquireMaterial(materialNode, materialID, metadataGrant, 'garden.product.material-metadata.v1');
  }
  if (materialNode && materialID && contentGrant) {
    materials.content = await materialProduct.acquireMaterialContent(materialNode, materialID, contentGrant, 'garden.product.material-content.v1');
  }
  if (process.env.ACCEPTANCE_OTHER_MATERIAL_NODE && process.env.ACCEPTANCE_OTHER_MATERIAL_ID && metadataGrant) {
    materials.otherTargetWithOwnGrant = await materialProduct.acquireMaterial(
      process.env.ACCEPTANCE_OTHER_MATERIAL_NODE,
      process.env.ACCEPTANCE_OTHER_MATERIAL_ID,
      metadataGrant,
      'garden.product.material-metadata.v1',
    );
  }
  if (process.env.ACCEPTANCE_UNAVAILABLE_NODE && process.env.ACCEPTANCE_UNAVAILABLE_MATERIAL && process.env.ACCEPTANCE_UNAVAILABLE_CONTENT_GRANT) {
    materials.unavailableContent = await materialProduct.acquireMaterialContent(
      process.env.ACCEPTANCE_UNAVAILABLE_NODE,
      process.env.ACCEPTANCE_UNAVAILABLE_MATERIAL,
      process.env.ACCEPTANCE_UNAVAILABLE_CONTENT_GRANT,
      'garden.product.material-content.v1',
    );
  }
  if (process.env.ACCEPTANCE_CONTRIBUTION_GRANT && materialNode && materialID) {
    materials.withContributionAuthority = await materialProduct.acquireMaterialContent(
      materialNode,
      materialID,
      process.env.ACCEPTANCE_CONTRIBUTION_GRANT,
      'garden.product.material-content.v1',
    );
  }
  observations.material = materials;

  const contributionAuthority = process.env.ACCEPTANCE_CONTRIBUTION_GRANT || binding.product.grant_id;
  const contribution = await acquireContributionContext(
    product,
    organisation,
    'contribution:review',
    contributionAuthority,
    'garden.product.contribution.v1',
    expiresAt,
  );

  const rawRequest = async (ledger, method, path, body) => {
    const proof = credentialProvider(credentialEnv, origins[ledger], ledger);
    const headers = {
      Authorization: 'Bearer ' + await proof(),
      'Garden-Connection': ledger === 'product' ? binding.product.connection_id : ledger === 'organisation' ? binding.organisation.connection_id : binding.decision.connection_id,
    };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await fetch(origins[ledger] + '/v1/ledgers/' + ledger + '/' + path, {
      method,
      headers,
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(10000),
    });
    return response.status;
  };
  const raw = {
    productNode: await rawRequest('product', 'GET', 'node?id=' + encodeURIComponent('product:review')),
    productApply: await rawRequest('product', 'POST', 'apply', '{}'),
    organisationNode: await rawRequest('organisation', 'GET', 'node?id=' + encodeURIComponent('goal:organisation-hidden')),
    organisationApply: await rawRequest('organisation', 'POST', 'apply', '{}'),
    decisionNode: await rawRequest('decision', 'GET', 'node?id=' + encodeURIComponent('decision:hidden')),
    decisionApply: await rawRequest('decision', 'POST', 'apply', '{}'),
  };
  const activeAfter = await activeInterests();
  const finishedAt = Date.now();
  await emit({
    stage,
    persona,
    participant,
    pid: process.pid,
    startedAt,
    finishedAt,
    sentinelId: process.env.ACCEPTANCE_SENTINEL === '1' ? sentinelId : '',
    activeInterestsBefore: activeBefore,
    activeInterestsAfter: activeAfter,
    observations,
    contribution,
    raw,
  });
}
`

type acceptanceInterest struct {
	ID           string `json:"id"`
	Tenant       string `json:"tenant"`
	Ledger       string `json:"ledger"`
	Root         string `json:"root"`
	Relationship string `json:"relationship"`
	Purpose      string `json:"purpose"`
	Reason       string `json:"reason"`
	ExpiresAt    string `json:"expiresAt"`
}

type acceptanceDisclosure struct {
	AuthorityLedger string `json:"authority_ledger"`
	Grant           string `json:"grant"`
	Policy          string `json:"policy"`
	Purpose         string `json:"purpose"`
	InitialPosition int64  `json:"initial_position"`
	FinalPosition   int64  `json:"final_position"`
}

type acceptanceProductNode struct {
	ID         string                 `json:"id"`
	Name       string                 `json:"name"`
	Type       string                 `json:"type"`
	Attributes map[string]interface{} `json:"attributes"`
}

type acceptanceProductValue struct {
	Tenant      string                  `json:"tenant"`
	Ledger      string                  `json:"ledger"`
	Participant string                  `json:"participant"`
	Position    int64                   `json:"position"`
	Node        acceptanceProductNode   `json:"node"`
	Children    []acceptanceProductNode `json:"children"`
	Complete    bool                    `json:"complete"`
	Disclosure  acceptanceDisclosure    `json:"disclosure"`
}

type acceptanceOrganisationNode struct {
	ID         string                 `json:"id"`
	Name       string                 `json:"name"`
	Type       string                 `json:"type"`
	Attributes map[string]interface{} `json:"attributes"`
}

type acceptanceOrganisationValue struct {
	Tenant      string                     `json:"tenant"`
	Ledger      string                     `json:"ledger"`
	Participant string                     `json:"participant"`
	Position    int64                      `json:"position"`
	Node        acceptanceOrganisationNode `json:"node"`
	Disclosure  acceptanceDisclosure       `json:"disclosure"`
}

type acceptanceDecisionRelationship struct {
	LinkID     string `json:"link_id"`
	Type       string `json:"type"`
	FromNodeID string `json:"from_node_id"`
	ToNodeID   string `json:"to_node_id"`
	Direction  string `json:"direction"`
}

type acceptanceDecisionEvidence struct {
	ID               string `json:"id"`
	Title            string `json:"title"`
	DecisionID       string `json:"decision_id"`
	DecisionPosition int64  `json:"decision_position"`
	ContentLedger    string `json:"content_ledger"`
	EvidenceID       string `json:"evidence_id"`
	EvidenceVersion  string `json:"evidence_version"`
	ContentPosition  int64  `json:"content_position"`
	RecordedBy       string `json:"recorded_by"`
}

type acceptanceDecisionValue struct {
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
	Relationships []acceptanceDecisionRelationship `json:"relationships"`
	Evidence      []acceptanceDecisionEvidence     `json:"evidence"`
	Complete      bool                             `json:"complete"`
	Disclosure    acceptanceDisclosure             `json:"disclosure"`
}

type acceptanceMaterialDisclosure struct {
	AuthorityLedger         string `json:"authority_ledger"`
	NodeGrant               string `json:"node_grant"`
	NodePolicy              string `json:"node_policy"`
	MaterialGrant           string `json:"material_grant"`
	MaterialPolicy          string `json:"material_policy"`
	Purpose                 string `json:"purpose"`
	NodeInitialPosition     int64  `json:"node_initial_position"`
	NodeFinalPosition       int64  `json:"node_final_position"`
	MaterialInitialPosition int64  `json:"material_initial_position"`
	MaterialFinalPosition   int64  `json:"material_final_position"`
}

type acceptanceMaterialValue struct {
	Tenant      string `json:"tenant"`
	Ledger      string `json:"ledger"`
	Participant string `json:"participant"`
	Position    int64  `json:"position"`
	Material    struct {
		ID            string `json:"id"`
		Node          string `json:"node"`
		Title         string `json:"title"`
		MediaType     string `json:"media_type"`
		ContentBase64 string `json:"content_base64"`
	} `json:"material"`
	Disclosure acceptanceMaterialDisclosure `json:"disclosure"`
}

type acceptanceQualifiedReference struct {
	Tenant string `json:"tenant"`
	Ledger string `json:"ledger"`
	ID     string `json:"id"`
}

type acceptanceContributionAssertion struct {
	Tenant       string `json:"tenant"`
	Ledger       string `json:"ledger"`
	Participant  string `json:"participant"`
	Position     int64  `json:"position"`
	Relationship struct {
		ID             string                       `json:"id"`
		Type           string                       `json:"type"`
		From           acceptanceQualifiedReference `json:"from"`
		To             acceptanceQualifiedReference `json:"to"`
		EffectiveFrom  string                       `json:"effectiveFrom"`
		EffectiveUntil string                       `json:"effectiveUntil"`
	} `json:"relationship"`
	Disclosure struct {
		AuthorityLedger             string `json:"authority_ledger"`
		NodeGrant                   string `json:"node_grant"`
		NodePolicy                  string `json:"node_policy"`
		RelationshipGrant           string `json:"relationship_grant"`
		RelationshipPolicy          string `json:"relationship_policy"`
		Purpose                     string `json:"purpose"`
		NodeInitialPosition         int64  `json:"node_initial_position"`
		NodeFinalPosition           int64  `json:"node_final_position"`
		RelationshipInitialPosition int64  `json:"relationship_initial_position"`
		RelationshipFinalPosition   int64  `json:"relationship_final_position"`
	} `json:"disclosure"`
}

type acceptanceStateValue[T any] struct {
	State string `json:"state"`
	Value *T     `json:"value"`
}

type acceptanceMaterialObservations struct {
	Metadata                     acceptanceStateValue[acceptanceMaterialValue]  `json:"metadata"`
	Content                      *acceptanceStateValue[acceptanceMaterialValue] `json:"content"`
	ContentWithMetadataAuthority *acceptanceStateValue[acceptanceMaterialValue] `json:"contentWithMetadataAuthority"`
	CrossScopeDecisionCredential *acceptanceStateValue[acceptanceMaterialValue] `json:"crossScopeDecisionCredential"`
	OtherTargetWithOwnGrant      *acceptanceStateValue[acceptanceMaterialValue] `json:"otherTargetWithOwnGrant"`
	UnavailableContent           *acceptanceStateValue[acceptanceMaterialValue] `json:"unavailableContent"`
	WithContributionAuthority    *acceptanceStateValue[acceptanceMaterialValue] `json:"withContributionAuthority"`
}

type acceptanceObservations struct {
	ProductRoot          acceptanceStateValue[acceptanceProductValue]      `json:"productRoot"`
	ProductGoalReview    acceptanceStateValue[acceptanceProductValue]      `json:"productGoalReview"`
	ProductGoalPrivate   acceptanceStateValue[acceptanceProductValue]      `json:"productGoalPrivate"`
	ProductOther         acceptanceStateValue[acceptanceProductValue]      `json:"productOther"`
	ProductWrongPurpose  acceptanceStateValue[acceptanceProductValue]      `json:"productWrongPurpose"`
	ProductMissingGrant  acceptanceStateValue[acceptanceProductValue]      `json:"productMissingGrant"`
	ProductWithDecision  acceptanceStateValue[acceptanceProductValue]      `json:"productWithDecisionGrant"`
	ProductExtraGoal     *acceptanceStateValue[acceptanceProductValue]     `json:"productExtraGoal"`
	ProductExtraPrivate  *acceptanceStateValue[acceptanceProductValue]     `json:"productExtraPrivate"`
	ProductExtraOther    *acceptanceStateValue[acceptanceProductValue]     `json:"productExtraOther"`
	OrganisationShared   acceptanceStateValue[acceptanceOrganisationValue] `json:"organisationShared"`
	OrganisationHidden   acceptanceStateValue[acceptanceOrganisationValue] `json:"organisationHidden"`
	DecisionShared       acceptanceStateValue[acceptanceDecisionValue]     `json:"decisionShared"`
	DecisionHidden       acceptanceStateValue[acceptanceDecisionValue]     `json:"decisionHidden"`
	DecisionWrongPurpose acceptanceStateValue[acceptanceDecisionValue]     `json:"decisionWrongPurpose"`
	DecisionWithProduct  acceptanceStateValue[acceptanceDecisionValue]     `json:"decisionWithProductGrant"`
	Material             acceptanceMaterialObservations                    `json:"material"`
}

type acceptanceContributionContext struct {
	Consistency string                                                `json:"consistency"`
	Assertion   acceptanceStateValue[acceptanceContributionAssertion] `json:"assertion"`
	Target      *acceptanceStateValue[acceptanceOrganisationValue]    `json:"target"`
}

type acceptanceResult struct {
	Stage                  string                        `json:"stage"`
	Persona                string                        `json:"persona"`
	Participant            string                        `json:"participant"`
	PID                    int                           `json:"pid"`
	StartedAt              int64                         `json:"startedAt"`
	FinishedAt             int64                         `json:"finishedAt"`
	SentinelID             string                        `json:"sentinelId"`
	ActiveInterestsBefore  []acceptanceInterest          `json:"activeInterestsBefore"`
	ActiveInterestsAfter   []acceptanceInterest          `json:"activeInterestsAfter"`
	ActiveInterests        []acceptanceInterest          `json:"activeInterests"`
	InterestsBeforeRelease []acceptanceInterest          `json:"interestsBeforeRelease"`
	InterestsAfterRelease  []acceptanceInterest          `json:"interestsAfterRelease"`
	Observations           acceptanceObservations        `json:"observations"`
	Contribution           acceptanceContributionContext `json:"contribution"`
	Raw                    map[string]int                `json:"raw"`
}

type acceptanceObservationOptions struct {
	ExtraGoalGrant          string
	MaterialNode            string
	MaterialID              string
	MetadataGrant           string
	ContentGrant            string
	OtherNode               string
	OtherMaterial           string
	UnavailableNode         string
	UnavailableMaterial     string
	UnavailableContentGrant string
	ContributionGrant       string
	Sentinel                bool
	BarrierDir              string
	OtherPersona            string
}

func acceptanceAcceptState[T any](t *testing.T, label string, result acceptanceStateValue[T], want string) *T {
	t.Helper()
	if result.State != want {
		t.Fatalf("%s: got state %q, want %q", label, result.State, want)
	}
	if want == "fresh" {
		if result.Value == nil {
			t.Fatalf("%s: fresh result has no value", label)
		}
		return result.Value
	}
	if result.Value != nil {
		t.Fatalf("%s: %s result unexpectedly disclosed a value", label, want)
	}
	return nil
}

func acceptanceAcceptOptional[T any](t *testing.T, label string, result *acceptanceStateValue[T], want string) *T {
	t.Helper()
	if result == nil {
		t.Fatalf("%s: result missing, want %s", label, want)
	}
	return acceptanceAcceptState(t, label, *result, want)
}

func acceptanceAcceptNonFresh[T any](t *testing.T, label string, result acceptanceStateValue[T], allowed ...string) string {
	t.Helper()
	for _, want := range allowed {
		if result.State == want {
			if result.Value != nil {
				t.Fatalf("%s: %s result disclosed a value", label, result.State)
			}
			return result.State
		}
	}
	t.Fatalf("%s: got state %q, want one of %v", label, result.State, allowed)
	return ""
}

func acceptanceAcceptRevoked[T any](t *testing.T, label string, result acceptanceStateValue[T]) {
	t.Helper()
	acceptanceAcceptState(t, label, result, "unauthenticated")
}

func acceptanceAttributeString(t *testing.T, label string, attributes map[string]interface{}, key, want string) {
	t.Helper()
	value, ok := attributes[key].(string)
	if !ok || value != want {
		t.Fatalf("%s attribute %s: got %#v, want %q", label, key, attributes[key], want)
	}
}

func acceptanceAttributeStrings(t *testing.T, label string, attributes map[string]interface{}, key string, want []string) {
	t.Helper()
	raw, ok := attributes[key].([]interface{})
	if !ok {
		t.Fatalf("%s attribute %s: got %#v, want string list %v", label, key, attributes[key], want)
	}
	got := make([]string, 0, len(raw))
	for _, entry := range raw {
		value, ok := entry.(string)
		if !ok {
			t.Fatalf("%s attribute %s contains non-string %#v", label, key, entry)
		}
		got = append(got, value)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s attribute %s: got %v, want %v", label, key, got, want)
	}
}

func acceptanceAttributeAbsent(t *testing.T, label string, attributes map[string]interface{}, keys ...string) {
	t.Helper()
	for _, key := range keys {
		if value, present := attributes[key]; present {
			t.Fatalf("%s unexpectedly disclosed attribute %s=%#v", label, key, value)
		}
	}
}

func acceptanceProductChildIDs(children []acceptanceProductNode) []string {
	ids := make([]string, 0, len(children))
	for _, child := range children {
		ids = append(ids, child.ID)
	}
	return ids
}

func acceptanceCheckPeopleDisclosure(t *testing.T, label string, disclosure acceptanceDisclosure, grant, policy, purpose string) {
	t.Helper()
	if disclosure.AuthorityLedger != "people" || disclosure.Grant != grant || disclosure.Policy != policy || disclosure.Purpose != purpose || disclosure.InitialPosition < 0 || disclosure.FinalPosition < disclosure.InitialPosition {
		t.Fatalf("%s disclosure: got %+v, want people grant %s policy %s purpose %s", label, disclosure, grant, policy, purpose)
	}
}

func acceptanceCheckMaterialDisclosure(t *testing.T, label string, disclosure acceptanceMaterialDisclosure, nodeGrant, nodePolicy, materialGrant, materialPolicy, purpose string) {
	t.Helper()
	if disclosure.AuthorityLedger != "people" || disclosure.NodeGrant != nodeGrant || disclosure.NodePolicy != nodePolicy || disclosure.MaterialGrant != materialGrant || disclosure.MaterialPolicy != materialPolicy || disclosure.Purpose != purpose || disclosure.NodeInitialPosition < 0 || disclosure.NodeFinalPosition < disclosure.NodeInitialPosition || disclosure.MaterialInitialPosition < 0 || disclosure.MaterialFinalPosition < disclosure.MaterialInitialPosition {
		t.Fatalf("%s material disclosure: got %+v, want node grant %s policy %s material grant %s policy %s purpose %s", label, disclosure, nodeGrant, nodePolicy, materialGrant, materialPolicy, purpose)
	}
}

func acceptanceCheckSharedDecision(t *testing.T, label string, value *acceptanceDecisionValue, tenant, participant, grant, purpose, recordedBy string) {
	t.Helper()
	if value.Tenant != tenant || value.Ledger != "decision" || value.Participant != participant || value.Position < 0 {
		t.Fatalf("%s identity: got %+v", label, value)
	}
	if value.Decision.ID != "decision:shared" || value.Decision.Name != "Shared Decision" || value.Decision.Type != "resolution" {
		t.Fatalf("%s Decision: got %+v", label, value.Decision)
	}
	acceptanceAttributeString(t, label+" Decision", value.Decision.Attributes, "summary", "Shared Decision summary")
	acceptanceAttributeString(t, label+" Decision", value.Decision.Attributes, "rationale", "Shared Decision rationale")
	acceptanceAttributeString(t, label+" Decision", value.Decision.Attributes, "outcome", "approved")
	acceptanceAttributeStrings(t, label+" Decision", value.Decision.Attributes, "conditions", []string{"reviewed evidence"})
	acceptanceAttributeAbsent(t, label+" Decision", value.Decision.Attributes, "provenance", "authorityReport", "unexpected", "content_base64", "material")
	if !value.Complete {
		t.Fatalf("%s Decision response was incomplete", label)
	}
	relationships := map[string]string{}
	for _, relationship := range value.Relationships {
		relationships[relationship.LinkID] = relationship.Type + ":" + relationship.Direction + ":" + relationship.FromNodeID + "->" + relationship.ToNodeID
	}
	wantRelationships := map[string]string{
		"link:decision-evidence": "evidenced-by:outgoing:decision:shared->evidence-ref:shared",
		"link:decision-plan":     "implements:outgoing:decision:shared->decision:shared-plan",
	}
	if !reflect.DeepEqual(relationships, wantRelationships) {
		t.Fatalf("%s Decision relationships: got %+v want %+v", label, relationships, wantRelationships)
	}
	if len(value.Evidence) != 1 {
		t.Fatalf("%s Decision evidence count: got %d want 1", label, len(value.Evidence))
	}
	evidence := value.Evidence[0]
	if evidence.ID != "evidence-ref:shared" || evidence.Title != "Shared evidence reference" || evidence.DecisionID != "decision:shared" || evidence.DecisionPosition != 0 || evidence.ContentLedger != "content" || evidence.EvidenceID != "content:evidence:shared" || evidence.EvidenceVersion != "v1" || evidence.ContentPosition != 0 || evidence.RecordedBy != recordedBy {
		t.Fatalf("%s Decision evidence reference: got %+v", label, evidence)
	}
	acceptanceCheckPeopleDisclosure(t, label+" Decision", value.Disclosure, grant, governance.DecisionObservationPolicyVersion, purpose)
}

func acceptanceRawField(t *testing.T, raw []byte, keys ...string) []byte {
	t.Helper()
	current := json.RawMessage(raw)
	for _, key := range keys {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(current, &object); err != nil {
			t.Fatalf("raw field %v: %v", keys, err)
		}
		next, present := object[key]
		if !present {
			t.Fatalf("raw field %v missing %q", keys, key)
		}
		current = next
	}
	return []byte(current)
}

func acceptanceForbid(t *testing.T, raw []byte, values ...string) {
	t.Helper()
	text := string(raw)
	for _, value := range values {
		if strings.Contains(text, value) {
			t.Fatalf("participant output disclosed forbidden value %q", value)
		}
	}
}

func acceptanceDSN(t *testing.T, st *store.PostgresStore) string {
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

func acceptanceChildEnv(extra ...string) []string {
	env := make([]string, 0, len(os.Environ())+len(extra))
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GARDEN_") && !strings.HasPrefix(entry, "ACCEPTANCE_") {
			env = append(env, entry)
		}
	}
	return append(env, extra...)
}

func acceptanceBuildBinary(t *testing.T, parent, name string) string {
	t.Helper()
	path := filepath.Join(parent, name)
	build := exec.Command("go", "build", "-o", path, "./cmd/"+name)
	build.Dir = "../.."
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v %s", name, err, output)
	}
	return path
}

func acceptanceInitParticipantKey(t *testing.T, binary, path string) (public, fingerprint string) {
	t.Helper()
	output, err := exec.Command(binary, "init", path).CombinedOutput()
	if err != nil {
		t.Fatalf("participant key init: %v %s", err, output)
	}
	for _, line := range strings.Split(string(output), "\n") {
		if strings.HasPrefix(line, "Participant public key: ") {
			public = strings.TrimSpace(strings.TrimPrefix(line, "Participant public key: "))
		}
		if strings.HasPrefix(line, "Participant key fingerprint: ") {
			fingerprint = strings.TrimSpace(strings.TrimPrefix(line, "Participant key fingerprint: "))
		}
	}
	if public == "" || fingerprint == "" {
		t.Fatalf("participant key metadata unavailable: %s", output)
	}
	return public, fingerprint
}

func acceptanceStartService(t *testing.T, binary, name, scheme string, env []string) string {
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
		t.Fatalf("%s startup: %v %s", name, err, stderr.String())
	}
	return scheme + "://" + strings.TrimSpace(strings.TrimPrefix(line, "listening "))
}

func acceptanceRunNode(ctx context.Context, node, driver string, env []string) (acceptanceResult, []byte, error) {
	command := exec.CommandContext(ctx, node, driver)
	command.Env = env
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err := command.Run()
	raw := append([]byte(nil), stdout.Bytes()...)
	if err != nil {
		return acceptanceResult{}, raw, fmt.Errorf("%w stderr=%s stdout=%s", err, stderr.String(), stdout.String())
	}
	var result acceptanceResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return acceptanceResult{}, raw, fmt.Errorf("participant output parse: %w stdout=%s stderr=%s", err, stdout.String(), stderr.String())
	}
	return result, raw, nil
}

func acceptanceRunParticipant(t *testing.T, node, driver string, env []string) (acceptanceResult, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	result, raw, err := acceptanceRunNode(ctx, node, driver, env)
	if err != nil {
		t.Fatalf("participant process: %v", err)
	}
	return result, raw
}

type acceptanceRun struct {
	result acceptanceResult
	raw    []byte
	err    error
}

func acceptanceRunConcurrent(t *testing.T, node, driver string, alphaEnv, betaEnv []string) (acceptanceResult, []byte, acceptanceResult, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var alphaRun, betaRun acceptanceRun
	var wait sync.WaitGroup
	wait.Add(2)
	go func() {
		defer wait.Done()
		alphaRun.result, alphaRun.raw, alphaRun.err = acceptanceRunNode(ctx, node, driver, alphaEnv)
	}()
	go func() {
		defer wait.Done()
		betaRun.result, betaRun.raw, betaRun.err = acceptanceRunNode(ctx, node, driver, betaEnv)
	}()
	wait.Wait()
	if alphaRun.err != nil {
		t.Fatalf("alpha participant process: %v", alphaRun.err)
	}
	if betaRun.err != nil {
		t.Fatalf("beta participant process: %v", betaRun.err)
	}
	return alphaRun.result, alphaRun.raw, betaRun.result, betaRun.raw
}

func acceptanceOperationCounts(t *testing.T, people, product, organisation, decisions *store.PostgresStore) map[string]int {
	t.Helper()
	count := func(st *store.PostgresStore) int {
		t.Helper()
		var total int
		if err := st.DB().QueryRow(`SELECT count(*) FROM operations`).Scan(&total); err != nil {
			t.Fatal(err)
		}
		return total
	}
	return map[string]int{
		"people":       count(people),
		"product":      count(product),
		"organisation": count(organisation),
		"decision":     count(decisions),
	}
}

func acceptanceTLSFiles(t *testing.T, parent string) (certPath, keyPath, pin string) {
	t.Helper()
	fixtureTLS := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificate := fixtureTLS.TLS.Certificates[0]
	fixtureTLS.Close()
	certPath, keyPath = filepath.Join(parent, "service.crt"), filepath.Join(parent, "service.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(certificate.Certificate[0])
	return certPath, keyPath, hex.EncodeToString(digest[:])
}

func acceptanceApplyIntents(t *testing.T, service kernel.Service, actor string, intents ...domain.Intent) {
	t.Helper()
	plan, err := service.Plan(context.Background(), kernel.PlanRequest{ActorID: actor, Intents: intents})
	if err != nil {
		t.Fatalf("fixture plan: %v", err)
	}
	if _, err := service.Apply(context.Background(), kernel.ApplyRequest{ActorID: actor, PlanID: plan.ID, PlanHash: plan.Hash}); err != nil {
		t.Fatalf("fixture apply: %v", err)
	}
}

func TestIndependentConcurrentParticipantObservationPostgreSQL(t *testing.T) {
	people, product, organisation, decisions := onboardingStore(t), onboardingStore(t), onboardingStore(t), onboardingStore(t)
	productDSN, peopleDSN, organisationDSN, decisionDSN := acceptanceDSN(t, product), acceptanceDSN(t, people), acceptanceDSN(t, organisation), acceptanceDSN(t, decisions)
	parent := t.TempDir()
	ownerDir := filepath.Join(parent, "owner")
	if _, err := createKey(ownerDir); err != nil {
		t.Fatal(err)
	}
	ownerKey, err := readKey(ownerDir)
	if err != nil {
		t.Fatal(err)
	}
	tenant, issuer, audience := ownerProfile(ownerDir)
	if tenant == "" || issuer == "" || audience == "" {
		t.Fatal("owner profile unavailable")
	}
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	ownerPublic := ownerKey.Public().(ed25519.PublicKey)
	verifier := auth.Verifier{PublicKey: ownerPublic, Issuer: issuer, Audience: audience, Now: clock}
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
	for _, manager := range []struct{ id, ledger string }{{"grant:product-manager", "product"}, {"grant:organisation-manager", "organisation"}, {"grant:decision-manager", "decision"}} {
		grant := governance.Grant{ID: manager.id, Subject: founder.Participant, Permission: "manage", TargetLedger: manager.ledger, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(24 * time.Hour)}
		if _, err := governance.CreateGrant(founderContext, people, tenant, grant, clock); err != nil {
			t.Fatalf("manager grant %s: %v", manager.id, err)
		}
	}
	if err := foundation.EstablishOrganisation(founderContext, people, organisation, tenant, founder.Participant, "grant:organisation-manager", clock); err != nil {
		t.Fatalf("Organisation foundation: %v", err)
	}
	if err := foundation.EstablishDecision(founderContext, people, decisions, tenant, founder.Participant, "grant:decision-manager", clock); err != nil {
		t.Fatalf("Decision foundation: %v", err)
	}
	authPolicies := []struct{ id, ledger, manager string }{
		{"policy:product-participant-v1", "product", "grant:product-manager"},
		{"policy:organisation-participant-v1", "organisation", "grant:organisation-manager"},
		{"policy:decision-participant-v1", "decision", "grant:decision-manager"},
	}
	for _, entry := range authPolicies {
		policy := auth.AlgorithmPolicy{Version: entry.id, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(24 * time.Hour), ParticipantAlgorithms: []string{auth.ParticipantAlgorithmEd25519}}
		if _, err := governance.ManageAuthenticationPolicy(founderContext, people, tenant, entry.manager, entry.ledger, "issue", entry.id, issuer, policy, clock); err != nil {
			t.Fatalf("authentication policy %s: %v", entry.id, err)
		}
	}

	materialRoot := filepath.Join(parent, "materials")
	if err := os.Mkdir(materialRoot, 0700); err != nil {
		t.Fatal(err)
	}
	betaDigest, betaSize, err := materialblob.Stage(materialRoot, strings.NewReader("synthetic beta material content"))
	if err != nil {
		t.Fatal(err)
	}
	unavailableDigest, unavailableSize, err := materialblob.Stage(materialRoot, strings.NewReader("temporary unavailable material"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(materialRoot, unavailableDigest)); err != nil {
		t.Fatal(err)
	}

	productService := kernel.NewServiceWithValidators(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(_ context.Context, req kernel.ApplyRequest, _ domain.Plan) error {
		req.Authorization.Kind = "approval"
		return nil
	}, map[string]kernel.ValidateEffect{
		productledger.ValidatorID:             productledger.ValidateEffect,
		productledger.ContributionValidatorID: productledger.ContributionValidator(tenant),
	})
	productNode := func(id, kind, title string, data map[string]interface{}) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": map[string]interface{}{"ledger_id": "product", "resource_type": kind, "schema_version": "1.0.0", "data": data}}}
	}
	productLink := func(id, from, to string) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": id, "from_node_id": from, "to_node_id": to, "type": "contains"}}
	}
	acceptanceApplyIntents(t, productService, founder.Participant,
		productNode("product:review", "product", "Shared review product", map[string]interface{}{
			"description":      "Shared review product description",
			"purpose":          "Demonstrate independent governed observation",
			"snapshotMetadata": map[string]interface{}{"status": "active", "private": "product-private-snapshot"},
			"provenance":       map[string]interface{}{"private": "product-private-provenance"},
		}),
		productNode("product:other", "product", "product-other-private-name", map[string]interface{}{
			"description": "product-other-private-description",
			"purpose":     "product-other-private-purpose",
		}),
		productNode("goal:review", "goal", "Shared review goal", map[string]interface{}{"outcome": "shared-goal-outcome", "description": "Shared goal description", "snapshotMetadata": map[string]interface{}{"status": "active"}}),
		productNode("goal:review-private", "goal", "Private review goal", map[string]interface{}{"outcome": "private-goal-outcome", "description": "Private goal description", "provenance": map[string]interface{}{"private": "product-private-goal-provenance"}, "snapshotMetadata": map[string]interface{}{"status": "active"}}),
		productNode("job:review-a", "job", "Review Product evidence", map[string]interface{}{"jobToBeDone": "Assess Product evidence"}),
		productNode("job:review-b", "job", "Review Decision evidence", map[string]interface{}{"jobToBeDone": "Assess Decision evidence"}),
		productNode("job:review-private", "job", "Private review job", map[string]interface{}{"jobToBeDone": "Private review job"}),
		productNode("goal:other", "goal", "product-other-goal-private-name", map[string]interface{}{"outcome": "product-other-goal-hidden-outcome"}),
		productLink("link:product-goal", "product:review", "goal:review"),
		productLink("link:product-private-goal", "product:review", "goal:review-private"),
		productLink("link:goal-job-a", "goal:review", "job:review-a"),
		productLink("link:goal-job-b", "goal:review", "job:review-b"),
		productLink("link:private-goal-job", "goal:review-private", "job:review-private"),
		productLink("link:other-goal", "product:other", "goal:other"),
		domain.Intent{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "material:alpha", "node_id": "job:review-a", "content_ref": "https://example.invalid/material-alpha", "media_type": "text/plain", "meta": map[string]interface{}{"title": "Alpha shared material", "private": "material-alpha-private-metadata"}}},
		domain.Intent{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "material:beta", "node_id": "job:review-b", "content_ref": "garden-material://sha256/" + betaDigest, "hash": "sha256:" + betaDigest, "byte_size": float64(betaSize), "media_type": "text/plain", "meta": map[string]interface{}{"title": "Beta shared material", "private": "material-beta-private-metadata"}}},
		domain.Intent{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{"material_id": "material:unavailable", "node_id": "job:review-b", "content_ref": "garden-material://sha256/" + unavailableDigest, "hash": "sha256:" + unavailableDigest, "byte_size": float64(unavailableSize), "media_type": "text/plain", "meta": map[string]interface{}{"title": "Unavailable material"}}},
	)
	acceptanceApplyIntents(t, productService, founder.Participant, domain.Intent{Kind: domain.IntentActivateValidator, Payload: map[string]interface{}{"from": productledger.ValidatorID, "to": productledger.ContributionValidatorID}})
	acceptanceApplyIntents(t, productService, founder.Participant, productNode("contribution:review", "product-contribution", "Shared Product contribution", map[string]interface{}{
		"type":           "contributes-to",
		"from":           map[string]interface{}{"tenant": tenant, "ledger": "product", "id": "product:review"},
		"to":             map[string]interface{}{"tenant": tenant, "ledger": "organisation", "id": "goal:organisation-hidden"},
		"effectiveFrom":  now.Add(-time.Minute).Format(time.RFC3339Nano),
		"effectiveUntil": now.Add(time.Hour).Format(time.RFC3339Nano),
		"provenance":     map[string]interface{}{"private": "contribution-private-provenance"},
	}))

	organisationService := kernel.NewServiceWithValidators(organisation, planner.NewPlanner(organisation, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil }, map[string]kernel.ValidateEffect{organisationledger.ValidatorID: organisationledger.Validator(tenant)})
	organisationNode := func(id, title string, data map[string]interface{}) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": map[string]interface{}{"ledger_id": "organisation", "resource_type": "organisation-goal", "schema_version": "1.0.0", "data": data}}}
	}
	acceptanceApplyIntents(t, organisationService, founder.Participant,
		organisationNode("goal:organisation-review", "Shared Organisation goal", map[string]interface{}{"outcome": "organisation-shared-outcome", "description": "Organisation shared description"}),
		organisationNode("goal:organisation-hidden", "Hidden Organisation goal", map[string]interface{}{"outcome": "organisation-hidden-outcome", "description": "Organisation hidden description"}),
	)

	decisionService := kernel.NewServiceWithValidators(decisions, planner.NewPlanner(decisions, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil }, map[string]kernel.ValidateEffect{decisionledger.ValidatorID: decisionledger.Validator(tenant)})
	decisionNode := func(id, title, kind string, data map[string]interface{}) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": map[string]interface{}{"ledger_id": "decision", "schema_version": "1.0.0", "resource_type": kind, "data": data}}}
	}
	acceptanceApplyIntents(t, decisionService, founder.Participant,
		decisionNode("decision:shared", "Shared Decision", "resolution", map[string]interface{}{
			"title":           "Shared Decision",
			"summary":         "Shared Decision summary",
			"rationale":       "Shared Decision rationale",
			"outcome":         "approved",
			"conditions":      []string{"reviewed evidence"},
			"provenance":      map[string]interface{}{"private": "decision-private-provenance"},
			"authorityReport": "decision-private-authority-report",
			"unexpected":      "decision-unexpected",
		}),
		decisionNode("decision:shared-plan", "Shared Decision plan", "plan", map[string]interface{}{
			"title":      "Shared Decision plan",
			"summary":    "Shared Decision plan summary",
			"planHash":   strings.Repeat("a", 64),
			"operations": []map[string]interface{}{{"kind": "CreateNode"}},
			"provenance": map[string]interface{}{"private": "decision-plan-private-provenance"},
		}),
		decisionNode("decision:hidden", "Hidden Decision", "resolution", map[string]interface{}{
			"title":     "Hidden Decision",
			"summary":   "decision-hidden-summary",
			"rationale": "decision-hidden-rationale",
			"outcome":   "decision-hidden-outcome",
		}),
		domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "evidence-ref:shared", "title": "Shared evidence reference", "meta": map[string]interface{}{
			"kind": "decision-evidence-reference", "decision_id": "decision:shared", "content_ledger": "content", "evidence_id": "content:evidence:shared", "evidence_version": "v1", "decision_position": 0, "content_position": 0, "recorded_by": founder.Participant,
		}}},
	)
	acceptanceApplyIntents(t, decisionService, founder.Participant,
		domain.Intent{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:decision-evidence", "from_node_id": "decision:shared", "to_node_id": "evidence-ref:shared", "type": "evidenced-by"}},
		domain.Intent{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:decision-plan", "from_node_id": "decision:shared", "to_node_id": "decision:shared-plan", "type": "implements"}},
	)

	certPath, keyPath, pin := acceptanceTLSFiles(t, parent)
	ledgerBin := acceptanceBuildBinary(t, parent, "garden-ledger")
	participantKeyBin := acceptanceBuildBinary(t, parent, "garden-participant-key")
	ownerPublicBase64 := base64.StdEncoding.EncodeToString(ownerPublic)

	adminEnvironment := acceptanceChildEnv(
		"GARDEN_OPERATIONAL_PROFILE=local-owner",
		"GARDEN_TARGET_DSN="+productDSN,
		"GARDEN_PEOPLE_DSN="+peopleDSN,
		"GARDEN_DECISION_DSN="+decisionDSN,
		"GARDEN_ADMIN_PEOPLE_DSN="+peopleDSN,
		"GARDEN_DECISION_OBSERVATION_ADMIN=1",
		"GARDEN_ORGANISATION_ADMIN=1",
		"GARDEN_TLS_CERT_FILE="+certPath,
		"GARDEN_TLS_KEY_FILE="+keyPath,
		"GARDEN_TENANT="+tenant,
		"GARDEN_LEDGER_ID=product",
		"GARDEN_ISSUER="+issuer,
		"GARDEN_AUDIENCE="+audience,
		"GARDEN_AUTH_ED25519_PUBLIC_BASE64="+ownerPublicBase64,
		"GARDEN_BIND=127.0.0.1:0",
	)
	adminAddress := acceptanceStartService(t, ledgerBin, "owner administration", "https", adminEnvironment)
	productObservationEnvironment := acceptanceChildEnv(
		"GARDEN_TARGET_DSN="+productDSN,
		"GARDEN_PEOPLE_DSN="+peopleDSN,
		"GARDEN_DECISION_DSN="+decisionDSN,
		"GARDEN_LEDGER_ID=product",
		"GARDEN_PRODUCT_OBSERVATION=1",
		"GARDEN_CONNECTION_REQUIRED=1",
		"GARDEN_MATERIAL_DIR="+materialRoot,
		"GARDEN_TENANT="+tenant,
		"GARDEN_ISSUER="+issuer,
		"GARDEN_AUDIENCE="+audience,
		"GARDEN_AUTH_ED25519_PUBLIC_BASE64="+ownerPublicBase64,
		"GARDEN_AUTH_POLICY_ID=policy:product-participant-v1",
		"GARDEN_BIND=127.0.0.1:0",
	)
	productObservationAddress := acceptanceStartService(t, ledgerBin, "Product observation", "http", productObservationEnvironment)
	organisationObservationEnvironment := acceptanceChildEnv(
		"GARDEN_TARGET_DSN="+organisationDSN,
		"GARDEN_PEOPLE_DSN="+peopleDSN,
		"GARDEN_DECISION_DSN="+decisionDSN,
		"GARDEN_LEDGER_ID=organisation",
		"GARDEN_ORGANISATION_OBSERVATION=1",
		"GARDEN_CONNECTION_REQUIRED=1",
		"GARDEN_TENANT="+tenant,
		"GARDEN_ISSUER="+issuer,
		"GARDEN_AUDIENCE="+audience,
		"GARDEN_AUTH_ED25519_PUBLIC_BASE64="+ownerPublicBase64,
		"GARDEN_AUTH_POLICY_ID=policy:organisation-participant-v1",
		"GARDEN_BIND=127.0.0.1:0",
	)
	organisationObservationAddress := acceptanceStartService(t, ledgerBin, "Organisation observation", "http", organisationObservationEnvironment)
	decisionObservationEnvironment := acceptanceChildEnv(
		"GARDEN_TARGET_DSN="+decisionDSN,
		"GARDEN_PEOPLE_DSN="+peopleDSN,
		"GARDEN_DECISION_DSN="+decisionDSN,
		"GARDEN_LEDGER_ID=decision",
		"GARDEN_DECISION_OBSERVATION=1",
		"GARDEN_CONNECTION_REQUIRED=1",
		"GARDEN_TENANT="+tenant,
		"GARDEN_ISSUER="+issuer,
		"GARDEN_AUDIENCE="+audience,
		"GARDEN_AUTH_ED25519_PUBLIC_BASE64="+ownerPublicBase64,
		"GARDEN_AUTH_POLICY_ID=policy:decision-participant-v1",
		"GARDEN_BIND=127.0.0.1:0",
	)
	decisionObservationAddress := acceptanceStartService(t, ledgerBin, "Decision observation", "http", decisionObservationEnvironment)

	alphaAttempt := "a1b2c3d4e5f60718293a4b5c"
	betaAttempt := "b1c2d3e4f5061728394a5b6c"
	alphaKeyPath := filepath.Join(parent, "alpha-participant.key")
	betaKeyPath := filepath.Join(parent, "beta-participant.key")
	alphaPublic, alphaFingerprint := acceptanceInitParticipantKey(t, participantKeyBin, alphaKeyPath)
	betaPublic, betaFingerprint := acceptanceInitParticipantKey(t, participantKeyBin, betaKeyPath)
	if alphaPublic == betaPublic || alphaFingerprint == betaFingerprint {
		t.Fatal("participants did not receive distinct keys")
	}
	alphaRequest := scopedObservationParticipantRequest{
		Attempt:              alphaAttempt,
		Participant:          "software:review-alpha",
		Title:                "Review alpha participant",
		ParticipantPublicKey: alphaPublic,
		ProductRoot:          "product:review",
		ProductContains:      true,
		OrganisationEntity:   "goal:organisation-review",
		Purpose:              "review-alpha-observation",
		ProductManager:       "grant:product-manager",
		OrganisationManager:  "grant:organisation-manager",
		DecisionID:           "decision:shared",
		DecisionPurpose:      "review-alpha-decision",
		DecisionManager:      "grant:decision-manager",
		Days:                 7,
	}
	betaRequest := scopedObservationParticipantRequest{
		Attempt:              betaAttempt,
		Participant:          "software:review-beta",
		Title:                "Review beta participant",
		ParticipantPublicKey: betaPublic,
		ProductRoot:          "product:review",
		ProductContains:      false,
		OrganisationEntity:   "goal:organisation-review",
		Purpose:              "review-beta-observation",
		ProductManager:       "grant:product-manager",
		OrganisationManager:  "grant:organisation-manager",
		DecisionID:           "decision:shared",
		DecisionPurpose:      "review-beta-decision",
		DecisionManager:      "grant:decision-manager",
		Days:                 7,
	}
	for _, request := range []scopedObservationParticipantRequest{alphaRequest, betaRequest} {
		state, err := setupScopedObservationParticipant(context.Background(), ownerDir, adminAddress, certPath, pin, request, ownerKey, now)
		if err != nil {
			t.Fatalf("participant enrolment %s: %v", request.Participant, err)
		}
		if len(state.Steps) != 10 {
			t.Fatalf("participant enrolment %s step count: %d", request.Participant, len(state.Steps))
		}
		for index, step := range state.Steps {
			if !step.Confirmed {
				t.Fatalf("participant enrolment %s step %d not confirmed", request.Participant, index)
			}
		}
	}
	alphaBindingPath := filepath.Join(ownerDir, "scoped-observation-binding-"+alphaAttempt+".json")
	betaBindingPath := filepath.Join(ownerDir, "scoped-observation-binding-"+betaAttempt+".json")
	readBinding := func(path string) scopedObservationBinding {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var binding scopedObservationBinding
		if err := json.Unmarshal(raw, &binding); err != nil {
			t.Fatal(err)
		}
		return binding
	}
	alphaBinding, betaBinding := readBinding(alphaBindingPath), readBinding(betaBindingPath)
	alphaProductGrant, alphaOrganisationGrant, alphaProductConnection, alphaOrganisationConnection, alphaProductCredential, alphaOrganisationCredential := scopedObservationParticipantIDs(alphaAttempt)
	alphaDecisionGrant, alphaDecisionConnection, alphaDecisionCredential := scopedObservationDecisionParticipantIDs(alphaAttempt)
	betaProductGrant, betaOrganisationGrant, betaProductConnection, betaOrganisationConnection, betaProductCredential, betaOrganisationCredential := scopedObservationParticipantIDs(betaAttempt)
	betaDecisionGrant, betaDecisionConnection, betaDecisionCredential := scopedObservationDecisionParticipantIDs(betaAttempt)
	if alphaBinding.Participant != alphaRequest.Participant || betaBinding.Participant != betaRequest.Participant || alphaBinding.Fingerprint != alphaFingerprint || betaBinding.Fingerprint != betaFingerprint || alphaBinding.ParticipantPublicKey != alphaPublic || betaBinding.ParticipantPublicKey != betaPublic {
		t.Fatalf("participant bindings do not match independent keys: alpha=%+v beta=%+v", alphaBinding, betaBinding)
	}
	if alphaBinding.Decision == nil || betaBinding.Decision == nil || !reflect.DeepEqual(alphaBinding.Product.Scopes, []string{"ledger.observe-product:product"}) || !reflect.DeepEqual(alphaBinding.Organisation.Scopes, []string{"ledger.observe-entity:organisation"}) || !reflect.DeepEqual(alphaBinding.Decision.Scopes, []string{"ledger.observe-decision:decision"}) || !reflect.DeepEqual(betaBinding.Decision.Scopes, []string{"ledger.observe-decision:decision"}) {
		t.Fatalf("participant credential scopes are not exact observation scopes: alpha=%+v beta=%+v", alphaBinding, betaBinding)
	}
	if alphaBinding.Product.GrantID != alphaProductGrant || alphaBinding.Product.ConnectionID != alphaProductConnection || alphaBinding.Product.CredentialID != alphaProductCredential || alphaBinding.Organisation.GrantID != alphaOrganisationGrant || alphaBinding.Organisation.ConnectionID != alphaOrganisationConnection || alphaBinding.Organisation.CredentialID != alphaOrganisationCredential || alphaBinding.Decision.GrantID != alphaDecisionGrant || alphaBinding.Decision.ConnectionID != alphaDecisionConnection || alphaBinding.Decision.CredentialID != alphaDecisionCredential {
		t.Fatalf("alpha binding identities do not match enrolment journal: %+v", alphaBinding)
	}
	if betaBinding.Product.GrantID != betaProductGrant || betaBinding.Product.ConnectionID != betaProductConnection || betaBinding.Product.CredentialID != betaProductCredential || betaBinding.Organisation.GrantID != betaOrganisationGrant || betaBinding.Organisation.ConnectionID != betaOrganisationConnection || betaBinding.Organisation.CredentialID != betaOrganisationCredential || betaBinding.Decision.GrantID != betaDecisionGrant || betaBinding.Decision.ConnectionID != betaDecisionConnection || betaBinding.Decision.CredentialID != betaDecisionCredential {
		t.Fatalf("beta binding identities do not match enrolment journal: %+v", betaBinding)
	}
	if alphaBinding.Purpose == betaBinding.Purpose || alphaBinding.Decision.Purpose == betaBinding.Decision.Purpose || alphaBinding.Purpose == alphaBinding.Decision.Purpose || betaBinding.Purpose == betaBinding.Decision.Purpose || alphaBinding.Product.TargetResource != "product:review" || betaBinding.Product.TargetResource != "product:review" || alphaBinding.Organisation.TargetResource != "goal:organisation-review" || betaBinding.Organisation.TargetResource != "goal:organisation-review" || alphaBinding.Decision.TargetResource != "decision:shared" || betaBinding.Decision.TargetResource != "decision:shared" || alphaBinding.Decision.Purpose != alphaRequest.DecisionPurpose || betaBinding.Decision.Purpose != betaRequest.DecisionPurpose {
		t.Fatalf("participant disclosure scopes or purposes are not independently exact: alpha=%+v beta=%+v", alphaBinding, betaBinding)
	}
	if !reflect.DeepEqual(alphaBinding.Product.AllowedResources, []string{"product:review"}) || !reflect.DeepEqual(alphaBinding.Product.AllowedIncrements, []string{"contains"}) || len(betaBinding.Product.AllowedResources) != 1 || betaBinding.Product.AllowedResources[0] != "product:review" || len(betaBinding.Product.AllowedIncrements) != 0 || len(alphaBinding.Organisation.AllowedResources) != 0 || len(betaBinding.Organisation.AllowedResources) != 0 || len(alphaBinding.Decision.AllowedResources) != 0 || len(betaBinding.Decision.AllowedResources) != 0 {
		t.Fatalf("participant binding resource scopes are broader than intended: alpha=%+v beta=%+v", alphaBinding, betaBinding)
	}
	identities := map[string]string{}
	for role, id := range map[string]string{
		"alpha-participant": alphaRequest.Participant, "beta-participant": betaRequest.Participant,
		"alpha-product-credential": alphaProductCredential, "beta-product-credential": betaProductCredential,
		"alpha-organisation-credential": alphaOrganisationCredential, "beta-organisation-credential": betaOrganisationCredential,
		"alpha-decision-credential": alphaDecisionCredential, "beta-decision-credential": betaDecisionCredential,
		"alpha-product-connection": alphaProductConnection, "beta-product-connection": betaProductConnection,
		"alpha-organisation-connection": alphaOrganisationConnection, "beta-organisation-connection": betaOrganisationConnection,
		"alpha-decision-connection": alphaDecisionConnection, "beta-decision-connection": betaDecisionConnection,
		"alpha-product-grant": alphaProductGrant, "beta-product-grant": betaProductGrant,
		"alpha-organisation-grant": alphaOrganisationGrant, "beta-organisation-grant": betaOrganisationGrant,
		"alpha-decision-grant": alphaDecisionGrant, "beta-decision-grant": betaDecisionGrant,
	} {
		if previous, exists := identities[id]; exists {
			t.Fatalf("participant identities are shared: %s and %s both use %s", previous, role, id)
		}
		identities[id] = role
	}
	for _, id := range []string{
		alphaProductGrant, alphaOrganisationGrant, alphaProductConnection, alphaOrganisationConnection, alphaProductCredential, alphaOrganisationCredential, alphaDecisionGrant, alphaDecisionConnection, alphaDecisionCredential, alphaRequest.Participant,
		betaProductGrant, betaOrganisationGrant, betaProductConnection, betaOrganisationConnection, betaProductCredential, betaOrganisationCredential, betaDecisionGrant, betaDecisionConnection, betaDecisionCredential, betaRequest.Participant,
	} {
		node := scopedTestReadNode(t, people, id)
		if node == nil || node.Meta["status"] != "active" {
			t.Fatalf("enrolled participant node %s is not active: %+v", id, node)
		}
	}

	effectiveFrom, effectiveUntil := now.Add(-time.Minute), now.Add(24*time.Hour)
	createGrant := func(grant governance.Grant) {
		t.Helper()
		if _, err := governance.ManageGrant(founderContext, people, tenant, "grant:product-manager", "create", grant, clock); err != nil {
			t.Fatalf("extra grant %s: %v", grant.ID, err)
		}
	}
	betaGoalGrantID := "grant:beta-review-goal"
	createGrant(governance.Grant{ID: betaGoalGrantID, Subject: betaRequest.Participant, Permission: "observe-product", TargetLedger: "product", TargetResource: "product:review", Purpose: betaRequest.Purpose, PolicyVersion: governance.ProductSubtreeObservationPolicyVersion, AllowedResources: []string{"goal:review"}, AllowedIncrements: []string{"contains"}, EffectiveFrom: effectiveFrom, EffectiveUntil: effectiveUntil})
	alphaMaterialMetadataGrantID := "grant:material-alpha-metadata"
	createGrant(governance.Grant{ID: alphaMaterialMetadataGrantID, Subject: alphaRequest.Participant, Permission: "observe-material-metadata", TargetLedger: "product", TargetResource: "material:alpha", Purpose: alphaRequest.Purpose, PolicyVersion: governance.MaterialMetadataObservationPolicyVersion, AllowedResources: []string{"product:review", "job:review-a"}, EffectiveFrom: effectiveFrom, EffectiveUntil: effectiveUntil})
	betaMaterialMetadataGrantID := "grant:material-beta-metadata"
	createGrant(governance.Grant{ID: betaMaterialMetadataGrantID, Subject: betaRequest.Participant, Permission: "observe-material-metadata", TargetLedger: "product", TargetResource: "material:beta", Purpose: betaRequest.Purpose, PolicyVersion: governance.MaterialMetadataObservationPolicyVersion, AllowedResources: []string{"product:review", "job:review-b"}, EffectiveFrom: effectiveFrom, EffectiveUntil: effectiveUntil})
	betaMaterialContentGrantID := "grant:material-beta-content"
	createGrant(governance.Grant{ID: betaMaterialContentGrantID, Subject: betaRequest.Participant, Permission: "observe-material-content", TargetLedger: "product", TargetResource: "material:beta", Purpose: betaRequest.Purpose, PolicyVersion: governance.MaterialContentObservationPolicyVersion, AllowedResources: []string{"product:review", "job:review-b"}, EffectiveFrom: effectiveFrom, EffectiveUntil: effectiveUntil})
	unavailableMaterialContentGrantID := "grant:material-unavailable-content"
	createGrant(governance.Grant{ID: unavailableMaterialContentGrantID, Subject: betaRequest.Participant, Permission: "observe-material-content", TargetLedger: "product", TargetResource: "material:unavailable", Purpose: betaRequest.Purpose, PolicyVersion: governance.MaterialContentObservationPolicyVersion, AllowedResources: []string{"product:review", "job:review-b"}, EffectiveFrom: effectiveFrom, EffectiveUntil: effectiveUntil})
	alphaContributionGrantID := "grant:contribution-review"
	createGrant(governance.Grant{ID: alphaContributionGrantID, Subject: alphaRequest.Participant, Permission: "observe-product-contribution", TargetLedger: "product", TargetResource: "contribution:review", Purpose: alphaRequest.Purpose, PolicyVersion: governance.ProductContributionObservationPolicyVersion, AllowedResources: []string{"product:review", "product:review"}, EffectiveFrom: effectiveFrom, EffectiveUntil: effectiveUntil})

	registryDist, err := filepath.Abs("../../components/registry/dist")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(registryDist, "domains/product/scoped-observation-runtime.js")); err != nil {
		t.Fatalf("build Registry before integration test: %v", err)
	}
	driverPath := filepath.Join(parent, "participant-observation.mjs")
	if err := os.WriteFile(driverPath, []byte(acceptanceParticipantDriver), 0600); err != nil {
		t.Fatal(err)
	}
	observationEnv := func(stage, persona, bindingPath, keyPath, stateDir string, options acceptanceObservationOptions) []string {
		env := []string{
			"ACCEPTANCE_STAGE=" + stage,
			"ACCEPTANCE_PERSONA=" + persona,
			"ACCEPTANCE_BINDING=" + bindingPath,
			"ACCEPTANCE_KEY=" + keyPath,
			"ACCEPTANCE_PROOF_COMMAND=" + participantKeyBin,
			"ACCEPTANCE_TENANT=" + tenant,
			"ACCEPTANCE_STATE_DIR=" + stateDir,
			"ACCEPTANCE_PRODUCT_API=" + productObservationAddress,
			"ACCEPTANCE_ORGANISATION_API=" + organisationObservationAddress,
			"ACCEPTANCE_DECISION_API=" + decisionObservationAddress,
			"ACCEPTANCE_REGISTRY_DIST=" + registryDist,
		}
		for _, optional := range []struct{ name, value string }{
			{"ACCEPTANCE_EXTRA_GOAL_GRANT", options.ExtraGoalGrant},
			{"ACCEPTANCE_MATERIAL_NODE", options.MaterialNode},
			{"ACCEPTANCE_MATERIAL_ID", options.MaterialID},
			{"ACCEPTANCE_MATERIAL_METADATA_GRANT", options.MetadataGrant},
			{"ACCEPTANCE_MATERIAL_CONTENT_GRANT", options.ContentGrant},
			{"ACCEPTANCE_OTHER_MATERIAL_NODE", options.OtherNode},
			{"ACCEPTANCE_OTHER_MATERIAL_ID", options.OtherMaterial},
			{"ACCEPTANCE_UNAVAILABLE_NODE", options.UnavailableNode},
			{"ACCEPTANCE_UNAVAILABLE_MATERIAL", options.UnavailableMaterial},
			{"ACCEPTANCE_UNAVAILABLE_CONTENT_GRANT", options.UnavailableContentGrant},
			{"ACCEPTANCE_CONTRIBUTION_GRANT", options.ContributionGrant},
			{"ACCEPTANCE_BARRIER_DIR", options.BarrierDir},
			{"ACCEPTANCE_OTHER_PERSONA", options.OtherPersona},
		} {
			if optional.value != "" {
				env = append(env, optional.name+"="+optional.value)
			}
		}
		if options.Sentinel {
			env = append(env, "ACCEPTANCE_SENTINEL=1")
		}
		return acceptanceChildEnv(env...)
	}
	stageEnv := func(stage, persona, bindingPath, stateDir string) []string {
		return acceptanceChildEnv(
			"ACCEPTANCE_STAGE="+stage,
			"ACCEPTANCE_PERSONA="+persona,
			"ACCEPTANCE_BINDING="+bindingPath,
			"ACCEPTANCE_TENANT="+tenant,
			"ACCEPTANCE_STATE_DIR="+stateDir,
			"ACCEPTANCE_REGISTRY_DIST="+registryDist,
		)
	}

	alphaInitialState := filepath.Join(parent, "alpha-state-initial")
	betaInitialState := filepath.Join(parent, "beta-state-initial")
	initialBarrier := filepath.Join(parent, "barrier-initial")
	alphaOptions := acceptanceObservationOptions{
		MaterialNode:      "job:review-a",
		MaterialID:        "material:alpha",
		MetadataGrant:     alphaMaterialMetadataGrantID,
		OtherNode:         "job:review-b",
		OtherMaterial:     "material:beta",
		ContributionGrant: alphaContributionGrantID,
		Sentinel:          true,
		BarrierDir:        initialBarrier,
		OtherPersona:      "beta",
	}
	betaOptions := acceptanceObservationOptions{
		ExtraGoalGrant:          betaGoalGrantID,
		MaterialNode:            "job:review-b",
		MaterialID:              "material:beta",
		MetadataGrant:           betaMaterialMetadataGrantID,
		ContentGrant:            betaMaterialContentGrantID,
		OtherNode:               "job:review-a",
		OtherMaterial:           "material:alpha",
		UnavailableNode:         "job:review-b",
		UnavailableMaterial:     "material:unavailable",
		UnavailableContentGrant: unavailableMaterialContentGrantID,
		BarrierDir:              initialBarrier,
		OtherPersona:            "alpha",
	}

	checkProduct := func(label string, value *acceptanceProductValue, participant, grant, purpose string) {
		t.Helper()
		if value.Tenant != tenant || value.Ledger != "product" || value.Participant != participant || value.Position < 0 {
			t.Fatalf("%s product envelope: got %+v", label, value)
		}
		acceptanceCheckPeopleDisclosure(t, label, value.Disclosure, grant, governance.ProductSubtreeObservationPolicyVersion, purpose)
	}
	checkProductNode := func(label string, value acceptanceProductNode, id, name, kind string) {
		t.Helper()
		if value.ID != id || value.Name != name || value.Type != kind {
			t.Fatalf("%s product node: got %+v, want id=%s name=%q type=%s", label, value, id, name, kind)
		}
		acceptanceAttributeAbsent(t, label, value.Attributes, "provenance", "snapshotMetadata")
	}
	checkOrganisation := func(label string, value *acceptanceOrganisationValue, participant, grant, purpose string) {
		t.Helper()
		if value.Tenant != tenant || value.Ledger != "organisation" || value.Participant != participant || value.Position < 0 {
			t.Fatalf("%s organisation envelope: got %+v", label, value)
		}
		acceptanceCheckPeopleDisclosure(t, label, value.Disclosure, grant, governance.OrganisationEntityObservationPolicyVersion, purpose)
		acceptanceAttributeAbsent(t, label, value.Node.Attributes, "provenance", "effectiveFrom", "effectiveUntil")
	}
	checkMaterial := func(label string, value *acceptanceMaterialValue, participant, materialID, nodeID, nodeGrant, materialGrant, materialPolicy, purpose string) {
		t.Helper()
		if value.Tenant != tenant || value.Ledger != "product" || value.Participant != participant || value.Position < 0 || value.Material.ID != materialID || value.Material.Node != nodeID {
			t.Fatalf("%s material envelope: got %+v", label, value)
		}
		acceptanceCheckMaterialDisclosure(t, label, value.Disclosure, nodeGrant, governance.ProductSubtreeObservationPolicyVersion, materialGrant, materialPolicy, purpose)
	}
	checkRawBoundary := func(label string, statuses map[string]int) {
		t.Helper()
		if len(statuses) != 6 {
			t.Fatalf("%s raw boundary checks: got %d statuses, want 6: %v", label, len(statuses), statuses)
		}
		for endpoint, status := range statuses {
			if status == http.StatusOK {
				t.Fatalf("%s acquired raw Ledger endpoint %s", label, endpoint)
			}
		}
	}

	alphaForbidden := []string{
		"product-private-snapshot", "product-private-provenance", "product-private-goal-provenance",
		"product-other-private-name", "product-other-private-description", "product-other-private-purpose", "product-other-goal-hidden-outcome",
		"material-alpha-private-metadata", "material-beta-private-metadata", "contribution-private-provenance",
		"decision-private-provenance", "decision-plan-private-provenance", "decision-private-authority-report", "decision-unexpected", "Shared Decision plan summary",
		"decision-hidden-summary", "decision-hidden-rationale", "decision-hidden-outcome",
		"organisation-hidden-outcome", "organisation-hidden-description",
	}
	betaForbidden := append(append([]string{}, alphaForbidden...), "private-goal-outcome", "private-goal-description")
	alphaForeignIDs := []string{betaRequest.Participant, betaFingerprint, betaProductCredential, betaProductConnection, betaProductGrant, betaOrganisationCredential, betaOrganisationConnection, betaOrganisationGrant, betaDecisionCredential, betaDecisionConnection, betaDecisionGrant, betaGoalGrantID, betaMaterialMetadataGrantID, betaMaterialContentGrantID, unavailableMaterialContentGrantID}
	betaForeignIDs := []string{alphaRequest.Participant, alphaFingerprint, alphaProductCredential, alphaProductConnection, alphaProductGrant, alphaOrganisationCredential, alphaOrganisationConnection, alphaOrganisationGrant, alphaDecisionCredential, alphaDecisionConnection, alphaDecisionGrant, alphaMaterialMetadataGrantID, alphaContributionGrantID}

	verifyAlpha := func(label string, result acceptanceResult, raw []byte) {
		t.Helper()
		if result.Persona != "alpha" || result.Participant != alphaRequest.Participant || result.PID <= 0 || result.StartedAt <= 0 || result.FinishedAt < result.StartedAt {
			t.Fatalf("%s alpha process identity/timing: %+v", label, result)
		}
		acceptanceForbid(t, raw, alphaForbidden...)
		acceptanceForbid(t, raw, alphaForeignIDs...)
		root := acceptanceAcceptState(t, label+" alpha product root", result.Observations.ProductRoot, "fresh")
		checkProduct(label+" alpha product root", root, alphaRequest.Participant, alphaProductGrant, alphaRequest.Purpose)
		checkProductNode(label+" alpha product root", root.Node, "product:review", "Shared review product", "product")
		acceptanceAttributeString(t, label+" alpha product root", root.Node.Attributes, "description", "Shared review product description")
		acceptanceAttributeString(t, label+" alpha product root", root.Node.Attributes, "purpose", "Demonstrate independent governed observation")
		acceptanceAttributeString(t, label+" alpha product root", root.Node.Attributes, "status", "active")
		if !root.Complete || !reflect.DeepEqual(acceptanceProductChildIDs(root.Children), []string{"goal:review", "goal:review-private"}) {
			t.Fatalf("%s alpha product root children: %+v", label, root)
		}

		goal := acceptanceAcceptState(t, label+" alpha goal", result.Observations.ProductGoalReview, "fresh")
		checkProduct(label+" alpha goal", goal, alphaRequest.Participant, alphaProductGrant, alphaRequest.Purpose)
		checkProductNode(label+" alpha goal", goal.Node, "goal:review", "Shared review goal", "goal")
		acceptanceAttributeString(t, label+" alpha goal", goal.Node.Attributes, "outcome", "shared-goal-outcome")
		acceptanceAttributeString(t, label+" alpha goal", goal.Node.Attributes, "description", "Shared goal description")
		acceptanceAttributeString(t, label+" alpha goal", goal.Node.Attributes, "status", "active")
		if !goal.Complete || !reflect.DeepEqual(acceptanceProductChildIDs(goal.Children), []string{"job:review-a", "job:review-b"}) {
			t.Fatalf("%s alpha goal children: %+v", label, goal)
		}
		for _, child := range goal.Children {
			if len(child.Attributes) != 0 {
				t.Fatalf("%s alpha child summary disclosed attributes: %+v", label, child)
			}
		}

		privateGoal := acceptanceAcceptState(t, label+" alpha private goal", result.Observations.ProductGoalPrivate, "fresh")
		checkProduct(label+" alpha private goal", privateGoal, alphaRequest.Participant, alphaProductGrant, alphaRequest.Purpose)
		checkProductNode(label+" alpha private goal", privateGoal.Node, "goal:review-private", "Private review goal", "goal")
		acceptanceAttributeString(t, label+" alpha private goal", privateGoal.Node.Attributes, "outcome", "private-goal-outcome")
		if !privateGoal.Complete || !reflect.DeepEqual(acceptanceProductChildIDs(privateGoal.Children), []string{"job:review-private"}) {
			t.Fatalf("%s alpha private goal children: %+v", label, privateGoal)
		}
		for _, denied := range []struct {
			name  string
			value acceptanceStateValue[acceptanceProductValue]
		}{
			{"alpha product other", result.Observations.ProductOther},
			{"alpha wrong purpose", result.Observations.ProductWrongPurpose},
			{"alpha product decision grant", result.Observations.ProductWithDecision},
		} {
			acceptanceAcceptState(t, label+" "+denied.name, denied.value, "restricted")
		}
		acceptanceAcceptState(t, label+" alpha missing grant", result.Observations.ProductMissingGrant, "unavailable")
		if result.Observations.ProductExtraGoal != nil || result.Observations.ProductExtraPrivate != nil || result.Observations.ProductExtraOther != nil {
			t.Fatalf("%s alpha received another participant's Goal scope: %+v", label, result.Observations)
		}

		organisation := acceptanceAcceptState(t, label+" alpha organisation", result.Observations.OrganisationShared, "fresh")
		checkOrganisation(label+" alpha organisation", organisation, alphaRequest.Participant, alphaOrganisationGrant, alphaRequest.Purpose)
		if organisation.Node.ID != "goal:organisation-review" || organisation.Node.Name != "Shared Organisation goal" || organisation.Node.Type != "organisation-goal" {
			t.Fatalf("%s alpha organisation node: %+v", label, organisation.Node)
		}
		acceptanceAttributeString(t, label+" alpha organisation", organisation.Node.Attributes, "outcome", "organisation-shared-outcome")
		acceptanceAttributeString(t, label+" alpha organisation", organisation.Node.Attributes, "description", "Organisation shared description")
		acceptanceAcceptState(t, label+" alpha hidden organisation", result.Observations.OrganisationHidden, "restricted")

		decision := acceptanceAcceptState(t, label+" alpha Decision", result.Observations.DecisionShared, "fresh")
		acceptanceCheckSharedDecision(t, label+" alpha Decision", decision, tenant, alphaRequest.Participant, alphaDecisionGrant, alphaRequest.DecisionPurpose, founder.Participant)
		for _, denied := range []struct {
			name  string
			value acceptanceStateValue[acceptanceDecisionValue]
		}{
			{"alpha hidden Decision", result.Observations.DecisionHidden},
			{"alpha Decision wrong purpose", result.Observations.DecisionWrongPurpose},
			{"alpha Decision with Product grant", result.Observations.DecisionWithProduct},
		} {
			acceptanceAcceptState(t, label+" "+denied.name, denied.value, "restricted")
		}
		acceptanceForbid(t, acceptanceRawField(t, raw, "observations", "decisionShared"), "content_base64", "material:")
		acceptanceForbid(t, acceptanceRawField(t, raw, "observations", "productRoot"), "material:")

		materials := result.Observations.Material
		metadata := acceptanceAcceptState(t, label+" alpha material metadata", materials.Metadata, "fresh")
		checkMaterial(label+" alpha material metadata", metadata, alphaRequest.Participant, "material:alpha", "job:review-a", alphaProductGrant, alphaMaterialMetadataGrantID, governance.MaterialMetadataObservationPolicyVersion, alphaRequest.Purpose)
		if metadata.Material.Title != "Alpha shared material" || metadata.Material.MediaType != "text/plain" || metadata.Material.ContentBase64 != "" {
			t.Fatalf("%s alpha material metadata: %+v", label, metadata.Material)
		}
		acceptanceAcceptOptional(t, label+" alpha material metadata as content authority", materials.ContentWithMetadataAuthority, "restricted")
		acceptanceAcceptOptional(t, label+" alpha material contribution authority", materials.WithContributionAuthority, "restricted")
		acceptanceAcceptOptional(t, label+" alpha other material with own grant", materials.OtherTargetWithOwnGrant, "restricted")
		if materials.CrossScopeDecisionCredential == nil {
			t.Fatalf("%s alpha cross-scope Result missing", label)
		}
		crossScope := acceptanceAcceptNonFresh(t, label+" alpha Decision credential at Product boundary", *materials.CrossScopeDecisionCredential, "restricted", "unauthenticated")
		if materials.Content != nil || materials.UnavailableContent != nil {
			t.Fatalf("%s alpha observed unauthorised Material content: %+v", label, materials)
		}

		if result.Contribution.Consistency != "independent-ledger-reads" {
			t.Fatalf("%s alpha contribution consistency: %q", label, result.Contribution.Consistency)
		}
		assertion := acceptanceAcceptState(t, label+" alpha contribution assertion", result.Contribution.Assertion, "fresh")
		if assertion.Tenant != tenant || assertion.Ledger != "product" || assertion.Participant != alphaRequest.Participant || assertion.Position < 0 || assertion.Relationship.ID != "contribution:review" || assertion.Relationship.Type != "contributes-to" || assertion.Relationship.From != (acceptanceQualifiedReference{Tenant: tenant, Ledger: "product", ID: "product:review"}) || assertion.Relationship.To != (acceptanceQualifiedReference{Tenant: tenant, Ledger: "organisation", ID: "goal:organisation-hidden"}) || assertion.Relationship.EffectiveFrom == "" || assertion.Relationship.EffectiveUntil == "" {
			t.Fatalf("%s alpha contribution assertion: %+v", label, assertion)
		}
		d := assertion.Disclosure
		if d.AuthorityLedger != "people" || d.NodeGrant != alphaProductGrant || d.NodePolicy != governance.ProductSubtreeObservationPolicyVersion || d.RelationshipGrant != alphaContributionGrantID || d.RelationshipPolicy != governance.ProductContributionObservationPolicyVersion || d.Purpose != alphaRequest.Purpose || d.NodeInitialPosition < 0 || d.NodeFinalPosition < d.NodeInitialPosition || d.RelationshipInitialPosition < 0 || d.RelationshipFinalPosition < d.RelationshipInitialPosition {
			t.Fatalf("%s alpha contribution disclosure: %+v", label, assertion.Disclosure)
		}
		if result.Contribution.Target == nil {
			t.Fatalf("%s alpha contribution target was not independently checked", label)
		}
		acceptanceAcceptState(t, label+" alpha contribution target", *result.Contribution.Target, "restricted")
		acceptanceForbid(t, acceptanceRawField(t, raw, "contribution", "assertion"), "contribution-private-provenance", "organisation-hidden-outcome")

		checkRawBoundary(label+" alpha", result.Raw)
		t.Logf("evidence alpha %s: pid=%d participant=%s productRoot=%d->%d children=%v goal=%d->%d org=%d->%d decision=%d->%d materialMetadata=%d->%d contribution=%d->%d target=restricted crossScope=%s", label, result.PID, result.Participant, root.Disclosure.InitialPosition, root.Disclosure.FinalPosition, acceptanceProductChildIDs(root.Children), goal.Disclosure.InitialPosition, goal.Disclosure.FinalPosition, organisation.Disclosure.InitialPosition, organisation.Disclosure.FinalPosition, decision.Disclosure.InitialPosition, decision.Disclosure.FinalPosition, metadata.Disclosure.NodeInitialPosition, metadata.Disclosure.NodeFinalPosition, assertion.Disclosure.RelationshipInitialPosition, assertion.Disclosure.RelationshipFinalPosition, crossScope)
	}

	verifyBeta := func(label string, result acceptanceResult, raw []byte) {
		t.Helper()
		if result.Persona != "beta" || result.Participant != betaRequest.Participant || result.PID <= 0 || result.StartedAt <= 0 || result.FinishedAt < result.StartedAt {
			t.Fatalf("%s beta process identity/timing: %+v", label, result)
		}
		acceptanceForbid(t, raw, betaForbidden...)
		acceptanceForbid(t, raw, betaForeignIDs...)
		root := acceptanceAcceptState(t, label+" beta product root", result.Observations.ProductRoot, "fresh")
		checkProduct(label+" beta product root", root, betaRequest.Participant, betaProductGrant, betaRequest.Purpose)
		checkProductNode(label+" beta product root", root.Node, "product:review", "Shared review product", "product")
		acceptanceAttributeString(t, label+" beta product root", root.Node.Attributes, "description", "Shared review product description")
		acceptanceAttributeString(t, label+" beta product root", root.Node.Attributes, "purpose", "Demonstrate independent governed observation")
		acceptanceAttributeString(t, label+" beta product root", root.Node.Attributes, "status", "active")
		if root.Complete || len(root.Children) != 0 {
			t.Fatalf("%s beta root-only grant disclosed children: %+v", label, root)
		}
		for _, denied := range []struct {
			name  string
			value acceptanceStateValue[acceptanceProductValue]
		}{
			{"beta goal review without subtree grant", result.Observations.ProductGoalReview},
			{"beta private goal without subtree grant", result.Observations.ProductGoalPrivate},
			{"beta product other", result.Observations.ProductOther},
			{"beta wrong purpose", result.Observations.ProductWrongPurpose},
			{"beta product Decision grant", result.Observations.ProductWithDecision},
		} {
			acceptanceAcceptState(t, label+" "+denied.name, denied.value, "restricted")
		}
		acceptanceAcceptState(t, label+" beta missing grant", result.Observations.ProductMissingGrant, "unavailable")
		extraGoal := acceptanceAcceptOptional(t, label+" beta extra goal", result.Observations.ProductExtraGoal, "fresh")
		checkProduct(label+" beta extra goal", extraGoal, betaRequest.Participant, betaGoalGrantID, betaRequest.Purpose)
		checkProductNode(label+" beta extra goal", extraGoal.Node, "goal:review", "Shared review goal", "goal")
		acceptanceAttributeString(t, label+" beta extra goal", extraGoal.Node.Attributes, "outcome", "shared-goal-outcome")
		if !extraGoal.Complete || !reflect.DeepEqual(acceptanceProductChildIDs(extraGoal.Children), []string{"job:review-a", "job:review-b"}) {
			t.Fatalf("%s beta extra goal children: %+v", label, extraGoal)
		}
		acceptanceAcceptOptional(t, label+" beta extra private goal", result.Observations.ProductExtraPrivate, "restricted")
		acceptanceAcceptOptional(t, label+" beta extra other product", result.Observations.ProductExtraOther, "restricted")

		organisation := acceptanceAcceptState(t, label+" beta organisation", result.Observations.OrganisationShared, "fresh")
		checkOrganisation(label+" beta organisation", organisation, betaRequest.Participant, betaOrganisationGrant, betaRequest.Purpose)
		if organisation.Node.ID != "goal:organisation-review" || organisation.Node.Name != "Shared Organisation goal" || organisation.Node.Type != "organisation-goal" {
			t.Fatalf("%s beta organisation node: %+v", label, organisation.Node)
		}
		acceptanceAttributeString(t, label+" beta organisation", organisation.Node.Attributes, "outcome", "organisation-shared-outcome")
		acceptanceAcceptState(t, label+" beta hidden organisation", result.Observations.OrganisationHidden, "restricted")

		decision := acceptanceAcceptState(t, label+" beta Decision", result.Observations.DecisionShared, "fresh")
		acceptanceCheckSharedDecision(t, label+" beta Decision", decision, tenant, betaRequest.Participant, betaDecisionGrant, betaRequest.DecisionPurpose, founder.Participant)
		for _, denied := range []struct {
			name  string
			value acceptanceStateValue[acceptanceDecisionValue]
		}{
			{"beta hidden Decision", result.Observations.DecisionHidden},
			{"beta Decision wrong purpose", result.Observations.DecisionWrongPurpose},
			{"beta Decision with Product grant", result.Observations.DecisionWithProduct},
		} {
			acceptanceAcceptState(t, label+" "+denied.name, denied.value, "restricted")
		}
		acceptanceForbid(t, acceptanceRawField(t, raw, "observations", "decisionShared"), "content_base64", "material:")
		acceptanceForbid(t, acceptanceRawField(t, raw, "observations", "productRoot"), "material:")

		materials := result.Observations.Material
		metadata := acceptanceAcceptState(t, label+" beta material metadata", materials.Metadata, "fresh")
		checkMaterial(label+" beta material metadata", metadata, betaRequest.Participant, "material:beta", "job:review-b", betaGoalGrantID, betaMaterialMetadataGrantID, governance.MaterialMetadataObservationPolicyVersion, betaRequest.Purpose)
		if metadata.Material.Title != "Beta shared material" || metadata.Material.MediaType != "text/plain" || metadata.Material.ContentBase64 != "" {
			t.Fatalf("%s beta material metadata: %+v", label, metadata.Material)
		}
		content := acceptanceAcceptState(t, label+" beta material content", *materials.Content, "fresh")
		checkMaterial(label+" beta material content", content, betaRequest.Participant, "material:beta", "job:review-b", betaGoalGrantID, betaMaterialContentGrantID, governance.MaterialContentObservationPolicyVersion, betaRequest.Purpose)
		contentBytes, err := base64.StdEncoding.DecodeString(content.Material.ContentBase64)
		if err != nil || string(contentBytes) != "synthetic beta material content" {
			t.Fatalf("%s beta material content: decoded %q err=%v", label, contentBytes, err)
		}
		acceptanceAcceptOptional(t, label+" beta metadata as content authority", materials.ContentWithMetadataAuthority, "restricted")
		acceptanceAcceptOptional(t, label+" beta other material with own grant", materials.OtherTargetWithOwnGrant, "restricted")
		acceptanceAcceptOptional(t, label+" beta unavailable material content", materials.UnavailableContent, "unavailable")
		if materials.WithContributionAuthority != nil {
			t.Fatalf("%s beta observed Material with another participant's contribution authority: %+v", label, materials.WithContributionAuthority)
		}
		if materials.CrossScopeDecisionCredential == nil {
			t.Fatalf("%s beta cross-scope Result missing", label)
		}
		crossScope := acceptanceAcceptNonFresh(t, label+" beta Decision credential at Product boundary", *materials.CrossScopeDecisionCredential, "restricted", "unauthenticated")

		if result.Contribution.Consistency != "independent-ledger-reads" {
			t.Fatalf("%s beta contribution consistency: %q", label, result.Contribution.Consistency)
		}
		acceptanceAcceptState(t, label+" beta contribution without grant", result.Contribution.Assertion, "restricted")
		if result.Contribution.Target != nil {
			t.Fatalf("%s beta contribution target was acquired without assertion authority: %+v", label, result.Contribution.Target)
		}
		acceptanceForbid(t, acceptanceRawField(t, raw, "contribution", "assertion"), "contribution-private-provenance", "organisation-hidden-outcome")

		checkRawBoundary(label+" beta", result.Raw)
		t.Logf("evidence beta %s: pid=%d participant=%s productRoot=%d->%d children=%v extraGoal=%d->%d org=%d->%d decision=%d->%d materialMetadata=%d->%d materialContentBytes=%d unavailable=unavailable crossScope=%s", label, result.PID, result.Participant, root.Disclosure.InitialPosition, root.Disclosure.FinalPosition, acceptanceProductChildIDs(root.Children), extraGoal.Disclosure.InitialPosition, extraGoal.Disclosure.FinalPosition, organisation.Disclosure.InitialPosition, organisation.Disclosure.FinalPosition, decision.Disclosure.InitialPosition, decision.Disclosure.FinalPosition, metadata.Disclosure.NodeInitialPosition, metadata.Disclosure.NodeFinalPosition, len(contentBytes), crossScope)
	}

	t.Logf("boundaries: synthetic tenant=%s alpha participant=%s key=%s product=%s/%s org=%s/%s decision=%s/%s purposes product=%s decision=%s beta participant=%s key=%s product=%s/%s org=%s/%s decision=%s/%s purposes product=%s decision=%s", tenant, alphaRequest.Participant, alphaFingerprint, alphaProductGrant, alphaBinding.Product.PolicyVersion, alphaOrganisationGrant, alphaBinding.Organisation.PolicyVersion, alphaDecisionGrant, alphaBinding.Decision.PolicyVersion, alphaRequest.Purpose, alphaRequest.DecisionPurpose, betaRequest.Participant, betaFingerprint, betaProductGrant, betaBinding.Product.PolicyVersion, betaOrganisationGrant, betaBinding.Organisation.PolicyVersion, betaDecisionGrant, betaBinding.Decision.PolicyVersion, betaRequest.Purpose, betaRequest.DecisionPurpose)
	operationsBefore := acceptanceOperationCounts(t, people, product, organisation, decisions)
	alphaEnv := observationEnv("concurrent", "alpha", alphaBindingPath, alphaKeyPath, alphaInitialState, alphaOptions)
	betaEnv := observationEnv("concurrent", "beta", betaBindingPath, betaKeyPath, betaInitialState, betaOptions)
	alphaInitial, alphaInitialRaw, betaInitial, betaInitialRaw := acceptanceRunConcurrent(t, "node", driverPath, alphaEnv, betaEnv)
	if alphaInitial.PID == betaInitial.PID {
		t.Fatalf("participants shared a process: %d", alphaInitial.PID)
	}
	if alphaInitial.StartedAt >= betaInitial.FinishedAt || betaInitial.StartedAt >= alphaInitial.FinishedAt {
		t.Fatalf("participant observation intervals did not overlap: alpha=%d-%d beta=%d-%d", alphaInitial.StartedAt, alphaInitial.FinishedAt, betaInitial.StartedAt, betaInitial.FinishedAt)
	}
	t.Logf("concurrent interval evidence: alpha pid=%d interval=%d-%d beta pid=%d interval=%d-%d", alphaInitial.PID, alphaInitial.StartedAt, alphaInitial.FinishedAt, betaInitial.PID, betaInitial.StartedAt, betaInitial.FinishedAt)
	verifyAlpha("initial", alphaInitial, alphaInitialRaw)
	verifyBeta("initial", betaInitial, betaInitialRaw)
	if got := acceptanceOperationCounts(t, people, product, organisation, decisions); !reflect.DeepEqual(got, operationsBefore) {
		t.Fatalf("initial observation changed durable operations: got=%v want=%v", got, operationsBefore)
	}

	assertOperations := func(label string, want map[string]int) {
		t.Helper()
		if got := acceptanceOperationCounts(t, people, product, organisation, decisions); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s changed durable operations: got=%v want=%v", label, got, want)
		}
	}
	betaInterestsBefore, betaInterestsBeforeRaw := acceptanceRunParticipant(t, "node", driverPath, stageEnv("inspect", "beta", betaBindingPath, betaInitialState))
	_ = betaInterestsBeforeRaw
	if betaInterestsBefore.Stage != "inspect" || betaInterestsBefore.Persona != "beta" || betaInterestsBefore.Participant != betaRequest.Participant || betaInterestsBefore.PID <= 0 {
		t.Fatalf("beta interest inspection before release: %+v", betaInterestsBefore)
	}
	if !reflect.DeepEqual(betaInterestsBefore.ActiveInterests, betaInitial.ActiveInterestsAfter) {
		t.Fatalf("beta persisted interest state changed before release: got=%+v want=%+v", betaInterestsBefore.ActiveInterests, betaInitial.ActiveInterestsAfter)
	}
	if len(betaInterestsBefore.ActiveInterests) == 0 {
		t.Fatal("beta held no interests to protect from alpha release")
	}

	alphaRelease, alphaReleaseRaw := acceptanceRunParticipant(t, "node", driverPath, stageEnv("release", "alpha", alphaBindingPath, alphaInitialState))
	_ = alphaReleaseRaw
	if alphaRelease.Stage != "release" || alphaRelease.Persona != "alpha" || alphaRelease.Participant != alphaRequest.Participant || alphaRelease.PID <= 0 || alphaRelease.PID == alphaInitial.PID || alphaRelease.SentinelID != "acceptance-sentinel:alpha" {
		t.Fatalf("alpha release process: %+v", alphaRelease)
	}
	if !reflect.DeepEqual(alphaRelease.InterestsBeforeRelease, alphaInitial.ActiveInterestsAfter) {
		t.Fatalf("alpha interests before release differ from observed interests: got=%+v want=%+v", alphaRelease.InterestsBeforeRelease, alphaInitial.ActiveInterestsAfter)
	}
	if len(alphaRelease.InterestsAfterRelease) != 1 {
		t.Fatalf("alpha release did not preserve exactly the unrelated sentinel interest: %+v", alphaRelease.InterestsAfterRelease)
	}
	sentinel := alphaRelease.InterestsAfterRelease[0]
	if sentinel.ID != "acceptance-sentinel:alpha" || sentinel.Tenant != tenant || sentinel.Ledger != "product" || sentinel.Root != "product:unrelated" || sentinel.Relationship != "self" || sentinel.Purpose != alphaRequest.Purpose || sentinel.Reason != "software" {
		t.Fatalf("alpha unrelated interest sentinel changed during release: %+v", sentinel)
	}

	betaInterestsAfter, betaInterestsAfterRaw := acceptanceRunParticipant(t, "node", driverPath, stageEnv("inspect", "beta", betaBindingPath, betaInitialState))
	_ = betaInterestsAfterRaw
	if betaInterestsAfter.Stage != "inspect" || betaInterestsAfter.Persona != "beta" || betaInterestsAfter.Participant != betaRequest.Participant || betaInterestsAfter.PID <= 0 || betaInterestsAfter.PID == betaInterestsBefore.PID {
		t.Fatalf("beta interest inspection after release: %+v", betaInterestsAfter)
	}
	if !reflect.DeepEqual(betaInterestsAfter.ActiveInterests, betaInterestsBefore.ActiveInterests) {
		t.Fatalf("alpha interest release affected beta interests: before=%+v after=%+v", betaInterestsBefore.ActiveInterests, betaInterestsAfter.ActiveInterests)
	}
	t.Logf("interest release evidence: alpha released %d non-sentinel interests and retained sentinel=%s; beta retained %d interests unchanged pid=%d", len(alphaRelease.InterestsBeforeRelease)-1, sentinel.ID, len(betaInterestsAfter.ActiveInterests), betaInterestsBefore.PID)
	assertOperations("interest release", operationsBefore)

	assertFreshDirectory := func(path string) {
		t.Helper()
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("fresh participant state directory already exists: %s (%v)", path, err)
		}
	}
	alphaRestartState := filepath.Join(parent, "alpha-state-restart")
	betaRestartState := filepath.Join(parent, "beta-state-restart")
	assertFreshDirectory(alphaRestartState)
	assertFreshDirectory(betaRestartState)
	alphaRestartOptions := alphaOptions
	alphaRestartOptions.Sentinel = false
	alphaRestartOptions.BarrierDir = ""
	alphaRestartOptions.OtherPersona = ""
	betaRestartOptions := betaOptions
	betaRestartOptions.Sentinel = false
	betaRestartOptions.BarrierDir = ""
	betaRestartOptions.OtherPersona = ""

	alphaRestart, alphaRestartRaw := acceptanceRunParticipant(t, "node", driverPath, observationEnv("restart", "alpha", alphaBindingPath, alphaKeyPath, alphaRestartState, alphaRestartOptions))
	betaRestart, betaRestartRaw := acceptanceRunParticipant(t, "node", driverPath, observationEnv("restart", "beta", betaBindingPath, betaKeyPath, betaRestartState, betaRestartOptions))
	if len(alphaRestart.ActiveInterestsBefore) != 0 || len(betaRestart.ActiveInterestsBefore) != 0 {
		t.Fatalf("fresh participant process started with prior interests: alpha=%+v beta=%+v", alphaRestart.ActiveInterestsBefore, betaRestart.ActiveInterestsBefore)
	}
	if len(alphaRestart.ActiveInterestsAfter) == 0 || len(betaRestart.ActiveInterestsAfter) == 0 {
		t.Fatal("fresh participant process did not record explicit Runtime interests")
	}
	if alphaRestart.PID == alphaInitial.PID || betaRestart.PID == betaInitial.PID {
		t.Fatalf("participant process did not restart: alpha=%d/%d beta=%d/%d", alphaInitial.PID, alphaRestart.PID, betaInitial.PID, betaRestart.PID)
	}
	verifyAlpha("fresh-process restart", alphaRestart, alphaRestartRaw)
	verifyBeta("fresh-process restart", betaRestart, betaRestartRaw)
	if !reflect.DeepEqual(alphaInitial.Observations, alphaRestart.Observations) || !reflect.DeepEqual(alphaInitial.Contribution, alphaRestart.Contribution) || !reflect.DeepEqual(alphaInitial.Raw, alphaRestart.Raw) {
		t.Fatal("alpha fresh process did not reconstruct the same authorised understanding from Garden")
	}
	if !reflect.DeepEqual(betaInitial.Observations, betaRestart.Observations) || !reflect.DeepEqual(betaInitial.Contribution, betaRestart.Contribution) || !reflect.DeepEqual(betaInitial.Raw, betaRestart.Raw) {
		t.Fatal("beta fresh process did not reconstruct the same authorised understanding from Garden")
	}
	t.Logf("fresh-process reconstruction evidence: alpha pid %d->%d stateDir=%s beforeInterests=0 afterInterests=%d; beta pid %d->%d stateDir=%s beforeInterests=0 afterInterests=%d", alphaInitial.PID, alphaRestart.PID, filepath.Base(alphaRestartState), len(alphaRestart.ActiveInterestsAfter), betaInitial.PID, betaRestart.PID, filepath.Base(betaRestartState), len(betaRestart.ActiveInterestsAfter))
	assertOperations("fresh-process reconstruction", operationsBefore)

	verifyRevokedAlpha := func(label string, result acceptanceResult, raw []byte) {
		t.Helper()
		if result.Persona != "alpha" || result.Participant != alphaRequest.Participant || result.PID <= 0 || result.StartedAt <= 0 || result.FinishedAt < result.StartedAt {
			t.Fatalf("%s revoked alpha process identity/timing: %+v", label, result)
		}
		acceptanceForbid(t, raw, alphaForbidden...)
		acceptanceForbid(t, raw, alphaForeignIDs...)
		acceptanceAcceptRevoked(t, label+" alpha product root", result.Observations.ProductRoot)
		acceptanceAcceptRevoked(t, label+" alpha goal", result.Observations.ProductGoalReview)
		acceptanceAcceptRevoked(t, label+" alpha private goal", result.Observations.ProductGoalPrivate)
		acceptanceAcceptRevoked(t, label+" alpha product other", result.Observations.ProductOther)
		acceptanceAcceptRevoked(t, label+" alpha wrong purpose", result.Observations.ProductWrongPurpose)
		acceptanceAcceptRevoked(t, label+" alpha missing grant", result.Observations.ProductMissingGrant)
		acceptanceAcceptRevoked(t, label+" alpha product decision grant", result.Observations.ProductWithDecision)
		acceptanceAcceptRevoked(t, label+" alpha organisation", result.Observations.OrganisationShared)
		acceptanceAcceptRevoked(t, label+" alpha hidden organisation", result.Observations.OrganisationHidden)
		acceptanceAcceptRevoked(t, label+" alpha Decision", result.Observations.DecisionShared)
		acceptanceAcceptRevoked(t, label+" alpha hidden Decision", result.Observations.DecisionHidden)
		acceptanceAcceptRevoked(t, label+" alpha Decision wrong purpose", result.Observations.DecisionWrongPurpose)
		acceptanceAcceptRevoked(t, label+" alpha Decision with Product grant", result.Observations.DecisionWithProduct)
		if result.Observations.ProductExtraGoal != nil || result.Observations.ProductExtraPrivate != nil || result.Observations.ProductExtraOther != nil {
			t.Fatalf("%s revoked alpha gained another participant's Goal scope: %+v", label, result.Observations)
		}
		materials := result.Observations.Material
		acceptanceAcceptRevoked(t, label+" alpha material metadata", materials.Metadata)
		acceptanceAcceptOptional(t, label+" alpha material metadata as content authority", materials.ContentWithMetadataAuthority, "unauthenticated")
		acceptanceAcceptOptional(t, label+" alpha material contribution authority", materials.WithContributionAuthority, "unauthenticated")
		acceptanceAcceptOptional(t, label+" alpha other material with own grant", materials.OtherTargetWithOwnGrant, "unauthenticated")
		acceptanceAcceptOptional(t, label+" alpha Decision credential at Product boundary", materials.CrossScopeDecisionCredential, "unauthenticated")
		if materials.Content != nil || materials.UnavailableContent != nil {
			t.Fatalf("%s revoked alpha acquired unauthorised Material content: %+v", label, materials)
		}
		acceptanceAcceptRevoked(t, label+" alpha contribution", result.Contribution.Assertion)
		if result.Contribution.Target != nil {
			t.Fatalf("%s revoked alpha acquired a contribution target: %+v", label, result.Contribution.Target)
		}
		acceptanceForbid(t, acceptanceRawField(t, raw, "contribution", "assertion"), "contribution-private-provenance", "organisation-hidden-outcome")
		checkRawBoundary(label+" revoked alpha", result.Raw)
		t.Logf("revoked participant evidence alpha %s: pid=%d participant=%s all product/organisation/decision/material/contribution outcomes=unauthenticated no value disclosed", label, result.PID, result.Participant)
	}

	peopleNodeIDsBeforeRevocation := scopedTestMutationNodeIDs(t, people)
	beforeRevocationCounts := acceptanceOperationCounts(t, people, product, organisation, decisions)
	if !reflect.DeepEqual(beforeRevocationCounts, operationsBefore) {
		t.Fatalf("observation changed durable operations before revocation: got=%v want=%v", beforeRevocationCounts, operationsBefore)
	}
	revocationRequest := scopedObservationRevocationRequest{Attempt: alphaAttempt, Participant: alphaRequest.Participant}
	if err := revokeScopedObservationParticipant(context.Background(), ownerDir, adminAddress, certPath, pin, revocationRequest, ownerKey, now); err != nil {
		t.Fatalf("alpha participant revocation: %v", err)
	}
	revocationName := "scoped-observation-revocation-" + alphaAttempt + ".json"
	revocation, err := loadNamedSetup(ownerDir, revocationName)
	if err != nil {
		t.Fatalf("load alpha revocation journal: %v", err)
	}
	if len(revocation.Steps) != 10 {
		t.Fatalf("alpha revocation step count: got %d want 10", len(revocation.Steps))
	}
	for index, step := range revocation.Steps {
		if !step.Confirmed {
			t.Fatalf("alpha revocation step %d not confirmed: %+v", index, step)
		}
	}
	wantRevocationOrder := []string{
		alphaProductCredential, alphaOrganisationCredential, alphaDecisionCredential,
		alphaProductConnection, alphaOrganisationConnection, alphaDecisionConnection,
		alphaProductGrant, alphaOrganisationGrant, alphaDecisionGrant,
		alphaRequest.Participant,
	}
	peopleNodeIDsAfterRevocation := scopedTestMutationNodeIDs(t, people)
	if len(peopleNodeIDsAfterRevocation) != len(peopleNodeIDsBeforeRevocation)+10 {
		t.Fatalf("alpha revocation durable operation count: got %d want %d", len(peopleNodeIDsAfterRevocation), len(peopleNodeIDsBeforeRevocation)+10)
	}
	if got := peopleNodeIDsAfterRevocation[len(peopleNodeIDsBeforeRevocation):]; !reflect.DeepEqual(got, wantRevocationOrder) {
		t.Fatalf("alpha revocation ordering: got %v want %v", got, wantRevocationOrder)
	}
	for _, id := range wantRevocationOrder {
		node := scopedTestReadNode(t, people, id)
		if node == nil || node.Meta["status"] != "revoked" {
			t.Fatalf("alpha enrolment node %s not revoked: %+v", id, node)
		}
	}
	betaEnrolmentIDs := []string{
		betaRequest.Participant,
		betaProductGrant, betaOrganisationGrant, betaDecisionGrant,
		betaProductConnection, betaOrganisationConnection, betaDecisionConnection,
		betaProductCredential, betaOrganisationCredential, betaDecisionCredential,
	}
	for _, id := range betaEnrolmentIDs {
		node := scopedTestReadNode(t, people, id)
		if node == nil || node.Meta["status"] != "active" {
			t.Fatalf("alpha revocation disrupted beta node %s: %+v", id, node)
		}
	}
	afterRevocationCounts := acceptanceOperationCounts(t, people, product, organisation, decisions)
	wantAfterRevocationCounts := map[string]int{
		"people":       beforeRevocationCounts["people"] + 10,
		"product":      beforeRevocationCounts["product"],
		"organisation": beforeRevocationCounts["organisation"],
		"decision":     beforeRevocationCounts["decision"],
	}
	if !reflect.DeepEqual(afterRevocationCounts, wantAfterRevocationCounts) {
		t.Fatalf("alpha revocation durable operation counts: got=%v want=%v", afterRevocationCounts, wantAfterRevocationCounts)
	}

	beforeRevocationReconcile := scopedTestMutationNodeIDs(t, people)
	interruptedRevocation, err := loadNamedSetup(ownerDir, revocationName)
	if err != nil {
		t.Fatalf("load revocation journal for interruption: %v", err)
	}
	for _, index := range []int{2, 5, 8} {
		interruptedRevocation.Steps[index].Attempted = true
		interruptedRevocation.Steps[index].Confirmed = false
		interruptedRevocation.Steps[index].EvidenceKind = ""
		interruptedRevocation.Steps[index].Evidence = nil
	}
	if err := saveNamedSetup(ownerDir, revocationName, interruptedRevocation, false); err != nil {
		t.Fatalf("simulate interrupted revocation: %v", err)
	}
	if err := revokeScopedObservationParticipant(context.Background(), ownerDir, adminAddress, certPath, pin, revocationRequest, ownerKey, now); err != nil {
		t.Fatalf("alpha revocation reconciliation: %v", err)
	}
	if got := scopedTestMutationNodeIDs(t, people); !reflect.DeepEqual(got, beforeRevocationReconcile) {
		t.Fatalf("revocation reconciliation dispatched additional effects: got=%v want=%v", got, beforeRevocationReconcile)
	}
	revocation, err = loadNamedSetup(ownerDir, revocationName)
	if err != nil {
		t.Fatalf("reload reconciled revocation journal: %v", err)
	}
	for _, expected := range []struct {
		index int
		kind  string
	}{{2, "authority-read"}, {5, "authority-history"}, {8, "authority-read"}} {
		step := revocation.Steps[expected.index]
		if !step.Confirmed || step.EvidenceKind != expected.kind {
			t.Fatalf("revocation step %d did not reconcile through %s: %+v", expected.index, expected.kind, step)
		}
	}
	if _, err := setupScopedObservationParticipant(context.Background(), ownerDir, adminAddress, certPath, pin, alphaRequest, ownerKey, now); err == nil || !strings.Contains(err.Error(), "re-enrolment") {
		t.Fatalf("revoked alpha attempt re-enrolled or failed unexpectedly: %v", err)
	}
	assertOperations("revocation reconciliation and re-enrolment refusal", afterRevocationCounts)
	t.Logf("revocation evidence alpha: participant=%s deterministic order=%v reconciledSteps=[2:authority-read 5:authority-history 8:authority-read] peopleOperationDelta=%d betaNodesActive=true reEnrolment=refused", alphaRequest.Participant, wantRevocationOrder, afterRevocationCounts["people"]-beforeRevocationCounts["people"])

	alphaRevokedState := filepath.Join(parent, "alpha-state-revoked")
	betaAfterRevocationState := filepath.Join(parent, "beta-state-after-alpha-revocation")
	assertFreshDirectory(alphaRevokedState)
	assertFreshDirectory(betaAfterRevocationState)
	alphaRevoked, alphaRevokedRaw := acceptanceRunParticipant(t, "node", driverPath, observationEnv("post-revocation", "alpha", alphaBindingPath, alphaKeyPath, alphaRevokedState, alphaRestartOptions))
	if len(alphaRevoked.ActiveInterestsBefore) != 0 {
		t.Fatalf("revoked alpha process started with prior interests: %+v", alphaRevoked.ActiveInterestsBefore)
	}
	if alphaRevoked.PID == alphaInitial.PID || alphaRevoked.PID == alphaRestart.PID {
		t.Fatalf("revoked alpha process was not fresh: initial=%d restart=%d revoked=%d", alphaInitial.PID, alphaRestart.PID, alphaRevoked.PID)
	}
	verifyRevokedAlpha("post-revocation", alphaRevoked, alphaRevokedRaw)
	assertOperations("revoked alpha observation", afterRevocationCounts)

	betaAfterRevocation, betaAfterRevocationRaw := acceptanceRunParticipant(t, "node", driverPath, observationEnv("post-revocation", "beta", betaBindingPath, betaKeyPath, betaAfterRevocationState, betaRestartOptions))
	if len(betaAfterRevocation.ActiveInterestsBefore) != 0 {
		t.Fatalf("beta post-revocation process started with prior interests: %+v", betaAfterRevocation.ActiveInterestsBefore)
	}
	if betaAfterRevocation.PID == betaInitial.PID || betaAfterRevocation.PID == betaRestart.PID {
		t.Fatalf("beta post-revocation process was not fresh: initial=%d restart=%d after=%d", betaInitial.PID, betaRestart.PID, betaAfterRevocation.PID)
	}
	verifyBeta("after alpha revocation", betaAfterRevocation, betaAfterRevocationRaw)
	peoplePositionDelta := afterRevocationCounts["people"] - beforeRevocationCounts["people"]
	if peoplePositionDelta != 10 {
		t.Fatalf("unexpected People authority position delta after alpha revocation: %d", peoplePositionDelta)
	}
	initialBetaRoot := acceptanceAcceptState(t, "initial beta root for position comparison", betaInitial.Observations.ProductRoot, "fresh")
	afterBetaRoot := acceptanceAcceptState(t, "post-revocation beta root for position comparison", betaAfterRevocation.Observations.ProductRoot, "fresh")
	initialBetaOrganisation := acceptanceAcceptState(t, "initial beta organisation for position comparison", betaInitial.Observations.OrganisationShared, "fresh")
	afterBetaOrganisation := acceptanceAcceptState(t, "post-revocation beta organisation for position comparison", betaAfterRevocation.Observations.OrganisationShared, "fresh")
	initialBetaDecision := acceptanceAcceptState(t, "initial beta Decision for position comparison", betaInitial.Observations.DecisionShared, "fresh")
	afterBetaDecision := acceptanceAcceptState(t, "post-revocation beta Decision for position comparison", betaAfterRevocation.Observations.DecisionShared, "fresh")
	initialBetaMaterial := acceptanceAcceptState(t, "initial beta material for position comparison", betaInitial.Observations.Material.Metadata, "fresh")
	afterBetaMaterial := acceptanceAcceptState(t, "post-revocation beta material for position comparison", betaAfterRevocation.Observations.Material.Metadata, "fresh")
	if afterBetaRoot.Disclosure.FinalPosition != initialBetaRoot.Disclosure.FinalPosition+int64(peoplePositionDelta) || afterBetaOrganisation.Disclosure.FinalPosition != initialBetaOrganisation.Disclosure.FinalPosition+int64(peoplePositionDelta) || afterBetaDecision.Disclosure.FinalPosition != initialBetaDecision.Disclosure.FinalPosition+int64(peoplePositionDelta) || afterBetaMaterial.Disclosure.MaterialFinalPosition != initialBetaMaterial.Disclosure.MaterialFinalPosition+int64(peoplePositionDelta) {
		t.Fatal("beta disclosure positions did not advance exactly with People authority history after alpha revocation")
	}
	if !reflect.DeepEqual(betaInitial.Contribution, betaAfterRevocation.Contribution) || !reflect.DeepEqual(betaInitial.Raw, betaAfterRevocation.Raw) {
		t.Fatal("alpha revocation disrupted beta's authorised understanding")
	}
	assertOperations("beta observation after alpha revocation", afterRevocationCounts)
	t.Logf("post-revocation isolation evidence: alpha pid=%d verified=unauthenticated; beta pid=%d verified=fresh unchanged from initial; durable operations=%v", alphaRevoked.PID, betaAfterRevocation.PID, afterRevocationCounts)
	t.Logf("acceptance evidence note: synthetic test-only participant and resource identities were used; no Work Items or parallel Product Tree were created; observation does not demonstrate governed execution or autonomous development")
}
