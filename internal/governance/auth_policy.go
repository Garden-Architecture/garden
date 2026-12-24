package governance

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/store"
)

// ManageAuthenticationPolicy records an owner-delegated, immutable policy
// version or revokes it through the existing People/Kernel change path.
func ManageAuthenticationPolicy(ctx context.Context, people *store.PostgresStore, tenant, manager, target, action, id, issuer string, policy auth.AlgorithmPolicy, clock func() time.Time) (*domain.Operation, error) {
	if people == nil || tenant == "" || manager == "" || target == "" || id == "" || clock == nil || (action != "issue" && action != "revoke") {
		return nil, fmt.Errorf("authentication policy management unavailable")
	}
	now := clock()
	actor, err := scoped(ctx, tenant, "people.grant", now)
	if err != nil {
		return nil, fmt.Errorf("authentication policy management denied")
	}
	var result *domain.Operation
	err = people.InWriteTransaction(ctx, func(call context.Context) error {
		ok, err := CheckGrant(call, people, manager, actor.Participant, "manage", target, clock())
		if err != nil || !ok {
			return fmt.Errorf("authentication policy manager denied")
		}
		var intent domain.Intent
		if action == "issue" {
			if !validPolicyIssuer(issuer) || policy.Version != id || (len(policy.TokenAlgorithms) == 0 && len(policy.ProofAlgorithms) == 0 && len(policy.ParticipantAlgorithms) == 0) || !policy.EffectiveFrom.Before(policy.EffectiveUntil) || !policy.EffectiveUntil.After(now) {
				return fmt.Errorf("invalid authentication policy")
			}
			for _, algorithm := range policy.TokenAlgorithms {
				if (algorithm != "ES256" && algorithm != "ML-DSA-65" && algorithm != "Ed25519") || policy.CheckTokenAlgorithm(algorithm, policy.EffectiveFrom) != nil {
					return fmt.Errorf("unsupported authentication algorithm")
				}
			}
			for _, algorithm := range policy.ProofAlgorithms {
				if (algorithm != "ES256" && algorithm != "ML-DSA-65") || policy.CheckProofAlgorithm(algorithm, policy.EffectiveFrom) != nil {
					return fmt.Errorf("invalid DPoP algorithm policy")
				}
			}
			for _, algorithm := range policy.ParticipantAlgorithms {
				if (algorithm != auth.ParticipantAlgorithmEd25519 && algorithm != auth.ParticipantAlgorithmMLDSA65) || policy.CheckParticipantAlgorithm(algorithm, policy.EffectiveFrom) != nil {
					return fmt.Errorf("invalid participant signature algorithm policy")
				}
			}
			meta := map[string]interface{}{"kind": "authentication-algorithm-policy", "tenant": tenant, "target_ledger": target, "issuer": issuer, "status": "active", "effective_from": policy.EffectiveFrom.UTC().Format(time.RFC3339Nano), "effective_until": policy.EffectiveUntil.UTC().Format(time.RFC3339Nano), "granting_authority": manager, "recorded_by": actor.Participant}
			if len(policy.TokenAlgorithms) > 0 {
				meta["token_algorithms"] = policy.TokenAlgorithms
			}
			if len(policy.ProofAlgorithms) > 0 {
				meta["proof_algorithms"] = policy.ProofAlgorithms
			}
			if len(policy.ParticipantAlgorithms) > 0 {
				meta["participant_algorithms"] = policy.ParticipantAlgorithms
			}
			intent = domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": "Authentication algorithm policy", "meta": meta}}
		} else {
			n, err := node(call, people, id)
			if err != nil || field(n.Meta, "kind") != "authentication-algorithm-policy" || field(n.Meta, "tenant") != tenant || field(n.Meta, "target_ledger") != target || field(n.Meta, "status") != "active" {
				return fmt.Errorf("authentication policy unavailable")
			}
			meta := cloneMeta(n.Meta)
			meta["status"] = "revoked"
			meta["revoked_at"] = now.UTC().Format(time.RFC3339Nano)
			meta["revoked_by"] = actor.Participant
			meta["management_authority"] = manager
			intent = domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": id, "title": n.Title, "meta": meta}}
		}
		guard := func(c context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
			p, err := scoped(c, tenant, "people.grant", clock())
			if err != nil || p.Participant != actor.Participant || req.ActorID != actor.Participant || len(plan.Expanded) != 1 || plan.Expanded[0].Payload["node_id"] != id {
				return fmt.Errorf("authentication policy management denied")
			}
			ok, err := CheckGrant(c, people, manager, actor.Participant, "manage", target, clock())
			if err != nil || !ok {
				return fmt.Errorf("authentication policy manager revoked")
			}
			return nil
		}
		result, err = appendIntent(call, people, actor.Participant, intent, guard)
		return err
	})
	return result, err
}

// validPolicyIssuer accepts the bounded issuer identifiers used by both OIDC
// providers (URLs with a host) and local synthetic services (opaque labels).
func validPolicyIssuer(issuer string) bool {
	if issuer == "" || len(issuer) > 2048 || strings.TrimSpace(issuer) != issuer {
		return false
	}
	if u, err := url.Parse(issuer); err == nil && u.Host != "" {
		return u.User == nil && u.Fragment == "" && u.RawQuery == ""
	}
	return !strings.ContainsAny(issuer, " \t\r\n/")
}

// ResolveAuthenticationPolicy resolves an explicitly selected version from
// authoritative People history, with a projection consistency check. The ID
// is a selection, never authority to create or alter the record.
func ResolveAuthenticationPolicy(ctx context.Context, people *store.PostgresStore, tenant, target, issuer, id string, at time.Time) (auth.AlgorithmPolicy, error) {
	if people == nil || tenant == "" || target == "" || issuer == "" || id == "" || at.IsZero() {
		return auth.AlgorithmPolicy{}, fmt.Errorf("%w: policy source", auth.ErrAuthenticationUnavailable)
	}
	var policy auth.AlgorithmPolicy
	err := store.ReadSnapshot(ctx, people.DB(), func(call context.Context) error {
		position, err := people.ResolveAsOf(call, domain.AsOf{})
		if err != nil {
			return err
		}
		tx, err := people.OpenTx(call)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		node, err := tx.GetNode(call, id, position)
		if err != nil {
			return err
		}
		meta := node.Meta
		if field(meta, "kind") != "authentication-algorithm-policy" || field(meta, "tenant") != tenant || field(meta, "target_ledger") != target || field(meta, "issuer") != issuer || field(meta, "status") != "active" {
			return fmt.Errorf("policy denied")
		}
		data, err := json.Marshal(meta)
		if err != nil {
			return err
		}
		var consistent bool
		err = store.Connection(call, people.DB()).QueryRowContext(call, `SELECT EXISTS(SELECT 1 FROM nodes WHERE node_id=$1 AND retired_seq IS NULL AND title=$2 AND meta_json=$3::jsonb)`, id, node.Title, string(data)).Scan(&consistent)
		if err != nil || !consistent {
			return fmt.Errorf("policy history and projection disagree")
		}
		from, err := time.Parse(time.RFC3339Nano, field(meta, "effective_from"))
		if err != nil {
			return err
		}
		until, err := time.Parse(time.RFC3339Nano, field(meta, "effective_until"))
		if err != nil {
			return err
		}
		policy = auth.AlgorithmPolicy{Version: id, EffectiveFrom: from, EffectiveUntil: until}
		if value, exists := meta["token_algorithms"]; exists {
			algorithms, ok := value.([]interface{})
			if !ok || len(algorithms) == 0 {
				return fmt.Errorf("invalid policy algorithms")
			}
			for _, v := range algorithms {
				s, ok := v.(string)
				if !ok {
					return fmt.Errorf("invalid policy algorithm")
				}
				policy.TokenAlgorithms = append(policy.TokenAlgorithms, s)
			}
			if err := policy.CheckTokenAlgorithm(policy.TokenAlgorithms[0], at); err != nil {
				return err
			}
		}
		if value, exists := meta["proof_algorithms"]; exists {
			proofs, ok := value.([]interface{})
			if !ok || len(proofs) == 0 {
				return fmt.Errorf("invalid proof algorithms")
			}
			for _, value := range proofs {
				algorithm, ok := value.(string)
				if !ok {
					return fmt.Errorf("invalid proof algorithm")
				}
				policy.ProofAlgorithms = append(policy.ProofAlgorithms, algorithm)
			}
			if err := policy.CheckProofAlgorithm(policy.ProofAlgorithms[0], at); err != nil {
				return err
			}
		}
		if value, exists := meta["participant_algorithms"]; exists {
			participants, ok := value.([]interface{})
			if !ok || len(participants) == 0 {
				return fmt.Errorf("invalid participant algorithms")
			}
			for _, value := range participants {
				algorithm, ok := value.(string)
				if !ok {
					return fmt.Errorf("invalid participant algorithm")
				}
				policy.ParticipantAlgorithms = append(policy.ParticipantAlgorithms, algorithm)
			}
			if err := policy.CheckParticipantAlgorithm(policy.ParticipantAlgorithms[0], at); err != nil {
				return err
			}
		}
		// Validate the policy's temporal and structural integrity regardless of
		// which algorithm an incoming credential later selects.
		if len(policy.TokenAlgorithms) == 0 && len(policy.ProofAlgorithms) == 0 && len(policy.ParticipantAlgorithms) == 0 {
			return fmt.Errorf("empty authentication policy")
		}
		return nil
	})
	if err != nil {
		return auth.AlgorithmPolicy{}, fmt.Errorf("%w: governed policy unavailable or invalid", auth.ErrAuthenticationUnavailable)
	}
	return policy, nil
}
