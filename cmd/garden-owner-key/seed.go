package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
)

type seedState struct {
	CertificateFingerprint string          `json:"certificate_fingerprint"`
	DecisionID             string          `json:"decision_id"`
	ApprovalGrant          string          `json:"approval_grant"`
	ExecutionGrant         string          `json:"execution_grant"`
	ApprovalExpires        time.Time       `json:"approval_expires"`
	Plan                   *domain.Plan    `json:"plan,omitempty"`
	ApprovalAttempted      bool            `json:"approval_attempted"`
	ApprovalConfirmed      bool            `json:"approval_confirmed"`
	ApprovalEvidence       json.RawMessage `json:"approval_evidence,omitempty"`
	EffectAttempted        bool            `json:"effect_attempted"`
	EffectConfirmed        bool            `json:"effect_confirmed"`
	EffectEvidence         json.RawMessage `json:"effect_evidence,omitempty"`
}

func saveSeed(dir string, state seedState, initial bool) error {
	return saveNamedSeed(dir, "synthetic-seed.json", state, initial)
}

func saveNamedSeed(dir, name string, state seedState, initial bool) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	var suffix [12]byte
	if _, err = rand.Read(suffix[:]); err != nil {
		return err
	}
	path, temp := filepath.Join(dir, name), filepath.Join(dir, "seed-pending-"+hex.EncodeToString(suffix[:]))
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if initial {
		if err = os.Link(temp, path); err != nil {
			return err
		}
		return os.Remove(temp)
	}
	return os.Rename(temp, path)
}

func loadSeed(dir string) (seedState, error) {
	return loadNamedSeed(dir, "synthetic-seed.json")
}

func loadNamedSeed(dir, name string) (seedState, error) {
	var state seedState
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return state, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return state, fmt.Errorf("unsafe seed state")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 1<<20 {
		return state, fmt.Errorf("seed state unavailable")
	}
	if err = json.Unmarshal(data, &state); err != nil {
		return state, fmt.Errorf("invalid seed state")
	}
	return state, nil
}

func productCall(ctx context.Context, service, cert, token, method, path string, payload []byte) ([]byte, error) {
	if !localService(service) || (path != "/v1/ledgers/product/plan" && path != "/v1/ledgers/product/apply" && !strings.HasPrefix(path, "/v1/ledgers/product/operation?plan_id=")) {
		return nil, fmt.Errorf("invalid Product endpoint")
	}
	transport, err := pinnedTransport(cert)
	if err != nil {
		return nil, err
	}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, method, service+path, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("redirect refused") }}
	response, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Product service unavailable or untrusted")
	}
	defer response.Body.Close()
	result, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil || response.StatusCode != http.StatusOK || !json.Valid(result) {
		return nil, fmt.Errorf("Product result unavailable or rejected")
	}
	return result, nil
}

func seedIntents() []domain.Intent {
	node := func(id, title, kind string, data map[string]interface{}) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": kind, "data": data}}}
	}
	link := func(id, from, to string) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": id, "from_node_id": from, "to_node_id": to, "type": "contains", "meta": map[string]interface{}{}}}
	}
	return []domain.Intent{node("product:synthetic", "Synthetic Product", "product", map[string]interface{}{"description": "Synthetic local verification context", "purpose": "Verify governed participation"}), node("goal:synthetic", "Synthetic outcome", "goal", map[string]interface{}{"outcome": "A testable local Garden"}), node("job:synthetic", "Synthetic work", "job", map[string]interface{}{"jobToBeDone": "When testing, verify governed participation"}), node("work:synthetic", "Synthetic Work Item", "work-item", map[string]interface{}{"description": "Verify synthetic onboarding", "snapshotMetadata": map[string]interface{}{"increment": "F1", "status": "planned"}}), link("link:synthetic-pg", "product:synthetic", "goal:synthetic"), link("link:synthetic-gj", "goal:synthetic", "job:synthetic"), link("link:synthetic-jw", "job:synthetic", "work:synthetic")}
}

func validSeedPlan(plan *domain.Plan) bool {
	return validExactSyntheticPlan(plan, seedIntents())
}

func validExactSyntheticPlan(plan *domain.Plan, intents []domain.Intent) bool {
	if plan == nil || plan.Validate() != nil || plan.ActorID != "person:owner" || plan.NamespaceID != nil || plan.PolicyReport.HasDenies() || len(plan.PolicyReport.Warns) != 0 || !reflect.DeepEqual(plan.Command, domain.CommandMetadata{}) || !reflect.DeepEqual(plan.Intents, intents) || len(plan.Expanded) != len(plan.Intents) {
		return false
	}
	for i, change := range plan.Expanded {
		if change.Kind != plan.Intents[i].Kind || change.NamespaceID != nil || !reflect.DeepEqual(change.Payload, plan.Intents[i].Payload) {
			return false
		}
	}
	return true
}

func validSeedApproval(meta map[string]interface{}, state seedState) bool {
	return meta["kind"] == "plan-approval" && meta["outcome"] == "approved" && meta["plan_id"] == state.Plan.ID && meta["plan_hash"] == state.Plan.Hash && meta["approver"] == "person:owner" && meta["executor"] == "person:owner" && meta["authority_version"] == state.ExecutionGrant && meta["approval_grant"] == state.ApprovalGrant && meta["target_ledger"] == "product" && meta["expires_at"] == state.ApprovalExpires.UTC().Format(time.RFC3339Nano)
}

func validSeedEffect(raw []byte, state seedState) bool {
	var op domain.Operation
	return json.Unmarshal(raw, &op) == nil && op.Validate() == nil && op.PlanID == state.Plan.ID && op.PlanHash == state.Plan.Hash && op.ActorID == "person:owner" && reflect.DeepEqual(op.Changes, state.Plan.Expanded) && op.Authorization != nil && op.Authorization.Reference == state.DecisionID
}

// seedSynthetic records approval and effect as separate steps. A lost response
// is reconciled against authoritative history; an unresolved result is never
// interpreted as rejection and is not blindly repeated.
func seedSynthetic(ctx context.Context, dir, service, cert, fingerprint string, key ed25519.PrivateKey, now time.Time) error {
	return executeSyntheticNamed(ctx, dir, service, cert, fingerprint, key, now, "synthetic-setup.json", "synthetic-owner-token", "synthetic-seed.json", seedIntents())
}

func executeSyntheticNamed(ctx context.Context, dir, service, cert, fingerprint string, key ed25519.PrivateKey, now time.Time, setupName, tokenName, stateName string, intents []domain.Intent) error {
	setup, err := loadNamedSetup(dir, setupName)
	if err != nil || len(setup.Steps) != 3 || setup.CertificateFingerprint != fingerprint || setup.Expires <= now.Unix() {
		return fmt.Errorf("synthetic owner setup unavailable")
	}
	for _, step := range setup.Steps {
		if !step.Confirmed {
			return fmt.Errorf("synthetic owner setup incomplete")
		}
	}
	path := filepath.Join(dir, tokenName)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return fmt.Errorf("owner token unavailable")
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 8192 {
		return fmt.Errorf("owner token unavailable")
	}
	token := strings.TrimSpace(string(raw))
	verifier := auth.Verifier{PublicKey: key.Public().(ed25519.PublicKey), Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Now: func() time.Time { return now }}
	verified, err := verifier.Authenticate(ctx, token, "ledger.apply")
	if err != nil {
		return fmt.Errorf("owner token unavailable or expired")
	}
	p, _ := auth.FromContext(verified)
	if p.CredentialID != setup.CredentialID || p.Participant != "person:owner" || p.Tenant != "garden.synthetic" {
		return fmt.Errorf("owner credential conflicts")
	}
	state, err := loadNamedSeed(dir, stateName)
	if os.IsNotExist(err) {
		var suffix [12]byte
		if _, err = rand.Read(suffix[:]); err != nil {
			return err
		}
		state = seedState{CertificateFingerprint: fingerprint, DecisionID: "decision:synthetic-seed-" + hex.EncodeToString(suffix[:]), ApprovalGrant: setup.Steps[0].ID, ExecutionGrant: setup.Steps[1].ID, ApprovalExpires: now.Add(30 * time.Minute).UTC()}
		if err = saveNamedSeed(dir, stateName, state, true); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if state.CertificateFingerprint != fingerprint || state.ApprovalGrant != setup.Steps[0].ID || state.ExecutionGrant != setup.Steps[1].ID {
		return fmt.Errorf("seed state conflicts")
	}
	if state.EffectConfirmed {
		if !validExactSyntheticPlan(state.Plan, intents) || !validSeedEffect(state.EffectEvidence, state) {
			return fmt.Errorf("retained synthetic effect evidence conflicts")
		}
		return nil
	}
	if !state.ApprovalExpires.After(now) {
		return fmt.Errorf("seed approval expired; retained state requires review")
	}
	if state.Plan == nil {
		payload, _ := json.Marshal(map[string]interface{}{"intents": intents})
		result, e := productCall(ctx, service, cert, token, http.MethodPost, "/v1/ledgers/product/plan", payload)
		if e != nil {
			return fmt.Errorf("synthetic plan unavailable")
		}
		var plan domain.Plan
		if json.Unmarshal(result, &plan) != nil || !validExactSyntheticPlan(&plan, intents) {
			return fmt.Errorf("synthetic plan differs from intended effects")
		}
		state.Plan = &plan
		if e = saveNamedSeed(dir, stateName, state, false); e != nil {
			return e
		}
	}
	if !validExactSyntheticPlan(state.Plan, intents) {
		return fmt.Errorf("retained synthetic plan differs from intended effects")
	}
	if !state.ApprovalConfirmed {
		if state.ApprovalAttempted {
			req := adminCallRequest{Service: service, CertificateFile: cert, Endpoint: "/v1/administration/approval", Tenant: "garden.synthetic", Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Subject: "owner:local", Participant: "person:owner", ManagerGrant: state.ApprovalGrant, RecordID: state.DecisionID}
			data, _ := json.Marshal(req)
			result, e := callAdmin(ctx, key, bytes.NewReader(data), now)
			if e != nil {
				return fmt.Errorf("approval outcome uncertain; no retry performed")
			}
			var n domain.Node
			if json.Unmarshal(result, &n) != nil || n.ID != state.DecisionID || !validSeedApproval(n.Meta, state) {
				return fmt.Errorf("recorded approval conflicts")
			}
			state.ApprovalEvidence = result
		} else {
			state.ApprovalAttempted = true
			if err = saveNamedSeed(dir, stateName, state, false); err != nil {
				return err
			}
			payload := map[string]interface{}{"approval_grant": state.ApprovalGrant, "target_ledger": "product", "decision_id": state.DecisionID, "plan_id": state.Plan.ID, "plan_hash": state.Plan.Hash, "executor": "person:owner", "execution_grant": state.ExecutionGrant, "expires": state.ApprovalExpires}
			data, e := setupRequest(service, cert, "/v1/administration/approvals", payload)
			if e != nil {
				return e
			}
			result, e := callAdmin(ctx, key, bytes.NewReader(data), now)
			if e != nil {
				return fmt.Errorf("approval outcome uncertain; retained state requires reconciliation")
			}
			var op domain.Operation
			if json.Unmarshal(result, &op) != nil || op.Validate() != nil || len(op.Changes) != 1 || op.Changes[0].Payload["node_id"] != state.DecisionID {
				return fmt.Errorf("approval receipt conflicts; retained state requires reconciliation")
			}
			meta, _ := op.Changes[0].Payload["meta"].(map[string]interface{})
			if !validSeedApproval(meta, state) {
				return fmt.Errorf("approval receipt conflicts; retained state requires reconciliation")
			}
			state.ApprovalEvidence = result
		}
		state.ApprovalConfirmed = true
		if err = saveNamedSeed(dir, stateName, state, false); err != nil {
			return err
		}
	}
	if state.EffectAttempted {
		result, e := productCall(ctx, service, cert, token, http.MethodGet, "/v1/ledgers/product/operation?plan_id="+url.QueryEscape(state.Plan.ID), nil)
		if e != nil {
			return fmt.Errorf("effect outcome uncertain; no retry performed")
		}
		if !validSeedEffect(result, state) {
			return fmt.Errorf("recorded effect conflicts")
		}
		state.EffectEvidence = result
	} else {
		state.EffectAttempted = true
		if err = saveNamedSeed(dir, stateName, state, false); err != nil {
			return err
		}
		payload, _ := json.Marshal(map[string]string{"plan_id": state.Plan.ID, "plan_hash": state.Plan.Hash, "approval_id": state.DecisionID})
		result, e := productCall(ctx, service, cert, token, http.MethodPost, "/v1/ledgers/product/apply", payload)
		if e != nil {
			return fmt.Errorf("effect outcome uncertain; retained state requires reconciliation")
		}
		if !validSeedEffect(result, state) {
			return fmt.Errorf("effect receipt conflicts; retained state requires reconciliation")
		}
		state.EffectEvidence = result
	}
	state.EffectConfirmed = true
	return saveNamedSeed(dir, stateName, state, false)
}
