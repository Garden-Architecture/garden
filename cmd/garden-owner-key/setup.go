package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/localgarden"
)

type setupStep struct {
	ID           string                 `json:"id"`
	Endpoint     string                 `json:"endpoint"`
	ManagerGrant string                 `json:"manager_grant,omitempty"`
	Payload      json.RawMessage        `json:"payload"`
	Expected     map[string]interface{} `json:"expected"`
	Changes      []setupChange          `json:"changes,omitempty"`
	ChangeKind   string                 `json:"change_kind,omitempty"`
	Attempted    bool                   `json:"attempted"`
	Confirmed    bool                   `json:"confirmed"`
	EvidenceKind string                 `json:"evidence_kind,omitempty"`
	Evidence     json.RawMessage        `json:"evidence,omitempty"`
}

// setupChange describes one exact change expected in a multi-change operation.
// It is intentionally narrow: existing single-change steps continue to use
// Expected and ChangeKind unchanged.
type setupChange struct {
	Kind       string                 `json:"kind"`
	NodeID     string                 `json:"node_id,omitempty"`
	LinkID     string                 `json:"link_id,omitempty"`
	Title      string                 `json:"title,omitempty"`
	Meta       map[string]interface{} `json:"meta,omitempty"`
	FromNodeID string                 `json:"from_node_id,omitempty"`
	ToNodeID   string                 `json:"to_node_id,omitempty"`
	LinkType   string                 `json:"link_type,omitempty"`
	Revoked    bool                   `json:"revoked,omitempty"`
}

type setupState struct {
	Service                string      `json:"service"`
	CertificateFingerprint string      `json:"certificate_fingerprint"`
	CredentialID           string      `json:"credential_id"`
	TokenFile              string      `json:"token_file,omitempty"`
	Expires                int64       `json:"expires"`
	Steps                  []setupStep `json:"steps"`
}

func saveSetup(dir string, state setupState, initial bool) error {
	return saveNamedSetup(dir, "synthetic-setup.json", state, initial)
}

func saveNamedSetup(dir, name string, state setupState, initial bool) error {
	path := filepath.Join(dir, name)
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	var suffix [12]byte
	if _, err = rand.Read(suffix[:]); err != nil {
		return err
	}
	temp := filepath.Join(dir, "setup-pending-"+hex.EncodeToString(suffix[:]))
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
		// A hard link provides an exclusive first install without replacing state.
		if err = os.Link(temp, path); err != nil {
			return err
		}
		if err = os.Remove(temp); err != nil {
			return err
		}
	} else if err = os.Rename(temp, path); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

func loadSetup(dir string) (setupState, error) {
	return loadNamedSetup(dir, "synthetic-setup.json")
}

func loadNamedSetup(dir, name string) (setupState, error) {
	var result setupState
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return result, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return result, fmt.Errorf("unsafe setup state")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 65536 {
		return result, fmt.Errorf("setup state unavailable")
	}
	if err = json.Unmarshal(data, &result); err != nil {
		return result, fmt.Errorf("invalid setup state")
	}
	return result, nil
}

func ownerProfile(dir string) (tenant, issuer, audience string) {
	if name, ok := strings.CutPrefix(filepath.Base(dir), ".garden-owner-named-"); ok {
		profile, err := localgarden.Named(name)
		if err == nil {
			return profile.Tenant, profile.Issuer, profile.Audience
		}
		return "", "", ""
	}
	if filepath.Base(dir) == ".garden-owner-architecture" {
		return "garden.architecture", "local-architecture-issuer", "garden-local-architecture"
	}
	return "garden.synthetic", "local-synthetic-issuer", "garden-local-synthetic"
}

func setupRequest(service, cert, endpoint string, payload interface{}) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	r := adminCallRequest{Service: service, CertificateFile: cert, Endpoint: endpoint, Tenant: "garden.synthetic", Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Subject: "owner:local", Participant: "person:owner", Payload: raw}
	return json.Marshal(r)
}

func reconcileSetup(ctx context.Context, dir, name, service, cert string, key ed25519.PrivateKey, now time.Time, state *setupState) error {
	return reconcileSetupMode(ctx, dir, name, service, cert, key, now, state, true)
}

func reconcileSetupMode(ctx context.Context, dir, name, service, cert string, key ed25519.PrivateKey, now time.Time, state *setupState, dispatch bool) error {
	tenant, issuer, audience := ownerProfile(dir)
	for i := range state.Steps {
		step := &state.Steps[i]
		manager := step.ManagerGrant
		if manager == "" {
			manager = "grant:owner-manager"
		}
		if step.Attempted {
			if len(step.Changes) != 0 {
				switch step.Endpoint {
				case "/v1/administration/connections":
					if err := reconcileConnectionStep(ctx, dir, name, service, cert, key, now, state, step, manager); err != nil {
						return err
					}
				case "/v1/administration/participants":
					if err := reconcileParticipantStep(ctx, dir, name, service, cert, key, now, state, step, manager); err != nil {
						return err
					}
				default:
					return fmt.Errorf("administration state conflicts; no change attempted")
				}
				continue
			}
			request := adminCallRequest{Service: service, CertificateFile: cert, Endpoint: "/v1/administration/authority", Tenant: tenant, Issuer: issuer, Audience: audience, Subject: "owner:local", Participant: "person:owner", ManagerGrant: manager, RecordID: step.ID}
			data, _ := json.Marshal(request)
			result, e := callAdmin(ctx, key, bytes.NewReader(data), now)
			if e != nil {
				return fmt.Errorf("previous administration outcome is uncertain; no retry performed")
			}
			var node domain.Node
			if json.Unmarshal(result, &node) != nil || node.ID != step.ID {
				return fmt.Errorf("authority reconciliation failed")
			}
			for field, value := range step.Expected {
				if !reflect.DeepEqual(node.Meta[field], value) {
					return fmt.Errorf("existing authority conflicts; no change attempted")
				}
			}
			step.Confirmed = true
			if step.EvidenceKind == "" {
				step.EvidenceKind = "authority-read"
				step.Evidence = append(json.RawMessage(nil), result...)
			}
			if e = saveNamedSetup(dir, name, *state, false); e != nil {
				return e
			}
			continue
		}
		if !dispatch {
			continue
		}
		if len(step.Changes) != 0 {
			switch step.Endpoint {
			case "/v1/administration/connections":
				if _, _, ok := setupStepConnectionIDs(step); !ok {
					return fmt.Errorf("administration state conflicts; no change attempted")
				}
			case "/v1/administration/participants":
				if !setupParticipantChangesValid(step.Changes) {
					return fmt.Errorf("administration state conflicts; no change attempted")
				}
			default:
				return fmt.Errorf("administration state conflicts; no change attempted")
			}
		}
		step.Attempted = true
		if err := saveNamedSetup(dir, name, *state, false); err != nil {
			return err
		}
		data, e := json.Marshal(adminCallRequest{Service: service, CertificateFile: cert, Endpoint: step.Endpoint, Tenant: tenant, Issuer: issuer, Audience: audience, Subject: "owner:local", Participant: "person:owner", Payload: step.Payload})
		if e != nil {
			return e
		}
		result, e := callAdmin(ctx, key, bytes.NewReader(data), now)
		if e != nil {
			return fmt.Errorf("administration outcome is uncertain; recorded state retained")
		}
		if len(step.Changes) != 0 {
			var operation domain.Operation
			if json.Unmarshal(result, &operation) != nil || !setupOperationMatches(operation, step.Changes) {
				return fmt.Errorf("administration receipt conflicts; retained state requires reconciliation")
			}
			step.Confirmed = true
			step.EvidenceKind = "operation-receipt"
			step.Evidence = append(json.RawMessage(nil), result...)
			if e = saveNamedSetup(dir, name, *state, false); e != nil {
				return e
			}
			continue
		}
		var operation domain.Operation
		expectedKind := step.ChangeKind
		if expectedKind == "" {
			expectedKind = domain.ChangeCreateNode
		}
		if json.Unmarshal(result, &operation) != nil || operation.Validate() != nil || operation.ActorID != "person:owner" || len(operation.Changes) != 1 || operation.Changes[0].Kind != expectedKind || operation.Changes[0].Payload["node_id"] != step.ID {
			return fmt.Errorf("administration receipt conflicts; retained state requires reconciliation")
		}
		meta, _ := operation.Changes[0].Payload["meta"].(map[string]interface{})
		for field, value := range step.Expected {
			if !reflect.DeepEqual(meta[field], value) {
				return fmt.Errorf("administration receipt conflicts; retained state requires reconciliation")
			}
		}
		step.Confirmed = true
		step.EvidenceKind = "operation-receipt"
		step.Evidence = append(json.RawMessage(nil), result...)
		if e = saveNamedSetup(dir, name, *state, false); e != nil {
			return e
		}
	}
	return nil
}

func reconcileConnectionStep(ctx context.Context, dir, name, service, cert string, key ed25519.PrivateKey, now time.Time, state *setupState, step *setupStep, manager string) error {
	tenant, issuer, audience := ownerProfile(dir)
	nodeID, linkID, ok := setupStepConnectionIDs(step)
	if !ok || step.Endpoint != "/v1/administration/connections" {
		return fmt.Errorf("connection reconciliation unavailable; no retry performed")
	}
	request := adminCallRequest{Service: service, CertificateFile: cert, Endpoint: "/v1/administration/authority-history", Tenant: tenant, Issuer: issuer, Audience: audience, Subject: "owner:local", Participant: "person:owner", ManagerGrant: manager, NodeID: nodeID, LinkID: linkID}
	data, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("connection reconciliation unavailable; no retry performed")
	}
	result, err := callAdmin(ctx, key, bytes.NewReader(data), now)
	if err != nil {
		return fmt.Errorf("previous administration outcome is uncertain; no retry performed")
	}
	var operations []domain.Operation
	if json.Unmarshal(result, &operations) != nil || operations == nil {
		return fmt.Errorf("previous administration outcome is uncertain; no retry performed")
	}
	if len(operations) == 0 || !setupOperationMatches(operations[0], step.Changes) {
		return fmt.Errorf("previous administration outcome is uncertain; no retry performed")
	}
	var matched []domain.Operation
	for _, operation := range operations {
		if setupOperationMatches(operation, step.Changes) {
			matched = append(matched, operation)
		}
	}
	if len(matched) != 1 {
		return fmt.Errorf("previous administration outcome is uncertain; no retry performed")
	}
	evidence, err := json.Marshal(matched[0])
	if err != nil {
		return fmt.Errorf("connection reconciliation failed")
	}
	step.Confirmed = true
	step.EvidenceKind = "authority-history"
	step.Evidence = evidence
	return saveNamedSetup(dir, name, *state, false)
}

func reconcileParticipantStep(ctx context.Context, dir, name, service, cert string, key ed25519.PrivateKey, now time.Time, state *setupState, step *setupStep, manager string) error {
	tenant, issuer, audience := ownerProfile(dir)
	if !setupParticipantChangesValid(step.Changes) || step.Endpoint != "/v1/administration/participants" {
		return fmt.Errorf("participant reconciliation unavailable; no retry performed")
	}
	request := adminCallRequest{Service: service, CertificateFile: cert, Endpoint: "/v1/administration/authority-history", Tenant: tenant, Issuer: issuer, Audience: audience, Subject: "owner:local", Participant: "person:owner", ManagerGrant: manager, NodeID: step.ID}
	data, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("participant reconciliation unavailable; no retry performed")
	}
	result, err := callAdmin(ctx, key, bytes.NewReader(data), now)
	if err != nil {
		return fmt.Errorf("previous administration outcome is uncertain; no retry performed")
	}
	var operations []domain.Operation
	if json.Unmarshal(result, &operations) != nil || operations == nil {
		return fmt.Errorf("previous administration outcome is uncertain; no retry performed")
	}
	if len(operations) == 0 || !setupOperationMatches(operations[0], step.Changes) {
		return fmt.Errorf("previous administration outcome is uncertain; no retry performed")
	}
	var matched []domain.Operation
	for _, operation := range operations {
		if setupOperationMatches(operation, step.Changes) {
			matched = append(matched, operation)
		}
	}
	if len(matched) != 1 {
		return fmt.Errorf("previous administration outcome is uncertain; no retry performed")
	}
	evidence, err := json.Marshal(matched[0])
	if err != nil {
		return fmt.Errorf("participant reconciliation failed")
	}
	step.Confirmed = true
	step.EvidenceKind = "authority-history"
	step.Evidence = evidence
	return saveNamedSetup(dir, name, *state, false)
}

func setupParticipantChangesValid(changes []setupChange) bool {
	if len(changes) != 1 {
		return false
	}
	change := changes[0]
	if change.NodeID == "" || change.Title == "" || change.Meta == nil || strings.HasPrefix(change.NodeID, "connection:") {
		return false
	}
	kind, _ := change.Meta["kind"].(string)
	tenant, _ := change.Meta["tenant"].(string)
	status, _ := change.Meta["status"].(string)
	if kind != "participant" || tenant == "" {
		return false
	}
	switch change.Kind {
	case domain.ChangeCreateNode:
		granting, _ := change.Meta["granting_authority"].(string)
		recordedBy, _ := change.Meta["recorded_by"].(string)
		return !change.Revoked && status == "active" && granting != "" && recordedBy == "person:owner"
	case domain.ChangeAmendNode:
		managing, _ := change.Meta["management_authority"].(string)
		return change.Revoked && status == "revoked" && managing != ""
	default:
		return false
	}
}

func setupStepConnectionIDs(step *setupStep) (string, string, bool) {
	if step == nil || !setupConnectionChangesValid(step.Changes) {
		return "", "", false
	}
	var nodeID, linkID string
	for _, change := range step.Changes {
		switch change.Kind {
		case domain.ChangeCreateNode, domain.ChangeAmendNode:
			if nodeID != "" || change.NodeID == "" {
				return "", "", false
			}
			nodeID = change.NodeID
		case domain.ChangeCreateLink, domain.ChangeRetireLink:
			if linkID != "" || change.LinkID == "" {
				return "", "", false
			}
			linkID = change.LinkID
		default:
			return "", "", false
		}
	}
	return nodeID, linkID, nodeID != "" && linkID != "" && step.ID == nodeID
}

func setupConnectionChangesValid(changes []setupChange) bool {
	if len(changes) != 2 {
		return false
	}
	var node, link *setupChange
	for i := range changes {
		change := &changes[i]
		switch change.Kind {
		case domain.ChangeCreateNode, domain.ChangeAmendNode:
			if node != nil || change.NodeID == "" || !strings.HasPrefix(change.NodeID, "connection:") || change.Title != "Trusted Connection" || change.Meta == nil {
				return false
			}
			node = change
		case domain.ChangeCreateLink, domain.ChangeRetireLink:
			if link != nil || change.LinkID == "" {
				return false
			}
			link = change
		default:
			return false
		}
	}
	if node == nil || link == nil || link.LinkID != "link:connection:"+strings.TrimPrefix(node.NodeID, "connection:") {
		return false
	}
	switch node.Kind {
	case domain.ChangeCreateNode:
		return link.Kind == domain.ChangeCreateLink && link.FromNodeID == node.NodeID && link.ToNodeID != "" && node.Meta["participant"] == link.ToNodeID && link.Meta["tenant"] == node.Meta["tenant"] && link.LinkType == "connects-participant" && node.Meta["status"] == "active"
	case domain.ChangeAmendNode:
		return link.Kind == domain.ChangeRetireLink && node.Revoked && node.Meta["status"] == "revoked"
	default:
		return false
	}
}

func setupOperationMatches(operation domain.Operation, expected []setupChange) bool {
	if operation.Validate() != nil || operation.ActorID != "person:owner" || len(operation.Changes) != len(expected) || len(expected) == 0 {
		return false
	}
	used := make([]bool, len(operation.Changes))
	for _, want := range expected {
		found := -1
		for i, actual := range operation.Changes {
			if used[i] || !setupChangeMatches(actual, want) {
				continue
			}
			if found != -1 {
				return false
			}
			found = i
		}
		if found == -1 {
			return false
		}
		used[found] = true
	}
	return true
}

func setupChangeMatches(actual domain.Change, want setupChange) bool {
	if actual.Kind != want.Kind || actual.Payload == nil {
		return false
	}
	switch want.Kind {
	case domain.ChangeCreateNode, domain.ChangeAmendNode:
		if want.NodeID == "" || actual.Payload["node_id"] != want.NodeID {
			return false
		}
		if want.Title != "" && actual.Payload["title"] != want.Title {
			return false
		}
		meta, ok := actual.Payload["meta"].(map[string]interface{})
		if !ok || !setupMetaMatches(meta, want.Meta, want.Revoked) {
			return false
		}
		return setupPayloadHasOnly(actual.Payload, "node_id", "title", "meta")
	case domain.ChangeCreateLink:
		if want.LinkID == "" || actual.Payload["link_id"] != want.LinkID || actual.Payload["from_node_id"] != want.FromNodeID || actual.Payload["to_node_id"] != want.ToNodeID || actual.Payload["type"] != want.LinkType {
			return false
		}
		meta, ok := actual.Payload["meta"].(map[string]interface{})
		return ok && setupMetaMatches(meta, want.Meta, false) && setupPayloadHasOnly(actual.Payload, "link_id", "from_node_id", "to_node_id", "type", "meta")
	case domain.ChangeRetireLink:
		return want.LinkID != "" && actual.Payload["link_id"] == want.LinkID && setupPayloadHasOnly(actual.Payload, "link_id")
	default:
		return false
	}
}

func setupMetaMatches(actual, expected map[string]interface{}, revoked bool) bool {
	if expected == nil {
		return false
	}
	allowedExtra := 0
	if revoked {
		allowedExtra = 2
		if value, ok := actual["revoked_at"].(string); !ok {
			return false
		} else if _, err := time.Parse(time.RFC3339Nano, value); err != nil {
			return false
		}
		if actual["revoked_by"] != "person:owner" {
			return false
		}
	}
	if len(actual) != len(expected)+allowedExtra {
		return false
	}
	for field, value := range expected {
		if !reflect.DeepEqual(actual[field], value) {
			return false
		}
	}
	return true
}

func setupPayloadHasOnly(payload map[string]interface{}, allowed ...string) bool {
	if len(payload) != len(allowed) {
		return false
	}
	for _, key := range allowed {
		if _, ok := payload[key]; !ok {
			return false
		}
	}
	return true
}

func ensureToken(ctx context.Context, dir, name string, principal auth.Principal, key ed25519.PrivateKey, now time.Time) error {
	token, err := auth.SignEd25519(principal, key)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		info, e := os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return fmt.Errorf("existing token is unavailable or unsafe")
		}
		existing, e := os.ReadFile(path)
		if e != nil || len(existing) > 8192 {
			return fmt.Errorf("existing token unavailable")
		}
		verifier := auth.Verifier{PublicKey: key.Public().(ed25519.PublicKey), Issuer: principal.Issuer, Audience: principal.Audience, Now: func() time.Time { return now }}
		if len(principal.Scopes) == 0 {
			return fmt.Errorf("credential scope unavailable")
		}
		verified, e := verifier.Authenticate(ctx, string(bytes.TrimSpace(existing)), principal.Scopes[0])
		if e != nil {
			return fmt.Errorf("existing token expired or invalid")
		}
		prior, _ := auth.FromContext(verified)
		if prior.CredentialID != principal.CredentialID || prior.Subject != principal.Subject || prior.Participant != principal.Participant || prior.Tenant != principal.Tenant || prior.ExpiresAt != principal.ExpiresAt || !reflect.DeepEqual(prior.Scopes, principal.Scopes) {
			return fmt.Errorf("existing token conflicts")
		}
		return nil
	}
	if err != nil {
		return err
	}
	if _, err = f.WriteString(token + "\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// setupOwner establishes only short-lived synthetic owner grants and a bound
// credential. An attempted request with an uncertain result is reconciled
// against recorded authority and never blindly retried.
func setupOwner(ctx context.Context, dir, service, cert, fingerprint string, key ed25519.PrivateKey, now time.Time) error {
	return setupOwnerNamed(ctx, dir, service, cert, fingerprint, key, now, "synthetic-setup.json", "synthetic-owner-token")
}

func setupOwnerNamed(ctx context.Context, dir, service, cert, fingerprint string, key ed25519.PrivateKey, now time.Time, setupName, tokenName string) error {
	tenant, issuer, audience := ownerProfile(dir)
	scopes := []string{"ledger.plan", "ledger.apply", "ledger.read:product"}
	if tenant == "garden.architecture" || strings.HasPrefix(tenant, "garden.named.") {
		scopes = append(scopes, "ledger.audit-identities:product", "ledger.stage-material:product")
	}
	state, err := loadNamedSetup(dir, setupName)
	if os.IsNotExist(err) {
		var random [12]byte
		if _, err = rand.Read(random[:]); err != nil {
			return err
		}
		suffix := hex.EncodeToString(random[:])
		from, until := now.Add(-time.Minute).UTC(), now.Add(time.Hour).UTC()
		state = setupState{Service: service, CertificateFingerprint: fingerprint, CredentialID: "credential:owner-" + suffix, Expires: until.Unix()}
		for _, permission := range []string{"approve", "execute"} {
			id := "grant:owner-" + permission + "-" + suffix
			grant := map[string]interface{}{"id": id, "subject": "person:owner", "permission": permission, "target_ledger": "product", "effective_from": from, "effective_until": until}
			payload, _ := json.Marshal(map[string]interface{}{"manager_grant": "grant:owner-manager", "action": "create", "grant": grant})
			state.Steps = append(state.Steps, setupStep{ID: id, Endpoint: "/v1/administration/grants", Payload: payload, Expected: map[string]interface{}{"kind": "authority-grant", "subject": "person:owner", "permission": permission, "target_ledger": "product", "status": "active", "effective_from": from.Format(time.RFC3339Nano), "effective_until": until.Format(time.RFC3339Nano)}})
		}
		credential := map[string]interface{}{"id": state.CredentialID, "subject": "owner:local", "participant": "person:owner", "issuer": issuer, "audience": audience, "scopes": scopes, "effective_from": from, "effective_until": until}
		payload, _ := json.Marshal(map[string]interface{}{"manager_grant": "grant:owner-manager", "target_ledger": "product", "action": "issue", "credential": credential})
		state.Steps = append(state.Steps, setupStep{ID: state.CredentialID, Endpoint: "/v1/administration/credentials", Payload: payload, Expected: map[string]interface{}{"kind": "participant-credential", "subject": "owner:local", "participant": "person:owner", "issuer": issuer, "audience": audience, "target_ledger": "product", "status": "active", "effective_from": from.Format(time.RFC3339Nano), "effective_until": until.Format(time.RFC3339Nano), "allowed_scopes": interfaces(scopes)}})
		if err = saveNamedSetup(dir, setupName, state, true); err != nil {
			return fmt.Errorf("setup state could not be preserved")
		}
	} else if err != nil {
		return err
	}
	// A restarted service may use a new loopback port. Its pinned certificate,
	// not the ephemeral address, identifies it for this reconciliation.
	if state.CertificateFingerprint != fingerprint || len(state.Steps) != 3 || state.Expires <= now.Unix() {
		return fmt.Errorf("setup state conflicts or has expired; no change attempted")
	}
	if err = reconcileSetup(ctx, dir, setupName, service, cert, key, now, &state); err != nil {
		return err
	}
	principal := auth.Principal{CredentialID: state.CredentialID, Subject: "owner:local", Participant: "person:owner", Tenant: tenant, Issuer: issuer, Audience: audience, Scopes: scopes, IssuedAt: now.Unix(), ExpiresAt: state.Expires}
	return ensureToken(ctx, dir, tokenName, principal, key, now)
}
