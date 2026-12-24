// Package governance implements a narrow, time-bounded genesis delegation path.
package governance

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/decisionledger"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/store"
)

// DescriptionEdit is an exact pre-authorised change, identified by digests.
type DescriptionEdit struct {
	WorkID     string `json:"work_id"`
	FromSHA256 string `json:"from_sha256"`
	ToSHA256   string `json:"to_sha256"`
}

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func validDescriptionEdits(edits []DescriptionEdit) bool {
	seen := map[string]bool{}
	for _, edit := range edits {
		key := edit.WorkID + ":" + edit.FromSHA256 + ":" + edit.ToSHA256
		if edit.WorkID == "" || !digestPattern.MatchString(edit.FromSHA256) || !digestPattern.MatchString(edit.ToSHA256) || edit.FromSHA256 == edit.ToSHA256 || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

type Grant struct {
	ID, Subject, Permission, TargetLedger  string
	EffectiveFrom, EffectiveUntil          time.Time
	TargetResource, PolicyVersion, Purpose string
	AllowedResources                       []string
	AllowedIncrements                      []string
	DescriptionEdits                       []DescriptionEdit
	RecordedPosition                       int64
}

func scoped(ctx context.Context, tenant, scope string, now time.Time) (auth.Principal, error) {
	p, ok := auth.FromContext(ctx)
	if !ok || p.Tenant != tenant || p.ExpiresAt <= now.Unix() {
		return p, fmt.Errorf("principal denied")
	}
	for _, v := range p.Scopes {
		if v == scope {
			return p, nil
		}
	}
	return p, fmt.Errorf("scope denied")
}
func node(ctx context.Context, st *store.PostgresStore, id string) (*domain.Node, error) {
	if st == nil {
		return nil, fmt.Errorf("Ledger unavailable")
	}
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
func field(m map[string]interface{}, k string) string { s, _ := m[k].(string); return s }
func service(st *store.PostgresStore, authorize kernel.AuthorizeApply) kernel.Service {
	return kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), authorize)
}
func appendIntent(ctx context.Context, st *store.PostgresStore, actor string, intent domain.Intent, authorize kernel.AuthorizeApply) (*domain.Operation, error) {
	svc := service(st, authorize)
	p, e := svc.Plan(ctx, kernel.PlanRequest{ActorID: actor, Intents: []domain.Intent{intent}})
	if e != nil {
		return nil, e
	}
	return svc.Apply(ctx, kernel.ApplyRequest{ActorID: actor, PlanID: p.ID, PlanHash: p.Hash})
}

// appendDecisionIntent registers the Decision validator for a bound Decision
// Ledger. Legacy unbound Ledgers keep their prior behaviour because the Kernel
// invokes a validator only when durable identity requires one.
func appendDecisionIntent(ctx context.Context, st *store.PostgresStore, tenant, actor string, intent domain.Intent, authorize kernel.AuthorizeApply) (*domain.Operation, error) {
	svc := kernel.NewServiceWithValidators(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), authorize, map[string]kernel.ValidateEffect{
		decisionledger.ValidatorID: decisionledger.Validator(tenant),
	})
	p, e := svc.Plan(ctx, kernel.PlanRequest{ActorID: actor, Intents: []domain.Intent{intent}})
	if e != nil {
		return nil, e
	}
	return svc.Apply(ctx, kernel.ApplyRequest{ActorID: actor, PlanID: p.ID, PlanHash: p.Hash})
}

// CreateGrant permits only the verified founding owner to create an explicit,
// Ledger-scoped grant which expires no later than the genesis authority.
func CreateGrant(ctx context.Context, people *store.PostgresStore, tenant string, g Grant, clock func() time.Time) (*domain.Operation, error) {
	if clock == nil {
		return nil, fmt.Errorf("clock unavailable")
	}
	now := clock()
	actor, e := scoped(ctx, tenant, "people.grant", now)
	if e != nil || people == nil {
		return nil, fmt.Errorf("grant denied")
	}
	if g.ID == "" || g.Subject == "" || g.TargetLedger == "" || (g.Permission != "execute" && g.Permission != "approve" && g.Permission != "manage" && g.Permission != "observe" && g.Permission != "routine") || !g.EffectiveUntil.After(now) || !g.EffectiveFrom.Before(g.EffectiveUntil) {
		return nil, fmt.Errorf("invalid bounded grant")
	}
	if g.Permission == "routine" && (g.TargetResource == "" || g.PolicyVersion == "" || len(g.AllowedResources) == 0 || len(g.AllowedIncrements) == 0 || !validDescriptionEdits(g.DescriptionEdits)) {
		return nil, fmt.Errorf("routine scope required")
	}
	var op *domain.Operation
	e = people.InWriteTransaction(ctx, func(c context.Context) error {
		var owner, genTenant, genesisLedger string
		var until *time.Time
		if e := store.Connection(c, people.DB()).QueryRowContext(c, `SELECT owner_id,tenant_id,ledger_id,authority_until FROM garden_genesis WHERE singleton=true`).Scan(&owner, &genTenant, &genesisLedger, &until); e != nil {
			return e
		}
		if until == nil || owner != actor.Participant || genTenant != tenant || genesisLedger != "people" || !now.Before(*until) {
			return fmt.Errorf("founding authority expired or out of scope")
		}
		// Reference policy: a scoped continuing manager can outlive genesis,
		// but every grant has a finite, locally configured maximum lifetime.
		if g.Permission == "manage" {
			if g.EffectiveUntil.After(now.Add(30 * 24 * time.Hour)) {
				return fmt.Errorf("manager duration exceeds policy")
			}
		} else if g.EffectiveUntil.After(*until) {
			return fmt.Errorf("founding grant exceeds authority")
		}
		meta := map[string]interface{}{"kind": "authority-grant", "subject": g.Subject, "permission": g.Permission, "target_ledger": g.TargetLedger, "effective_from": g.EffectiveFrom.UTC().Format(time.RFC3339Nano), "effective_until": g.EffectiveUntil.UTC().Format(time.RFC3339Nano), "status": "active", "grantor": actor.Participant}
		if g.Permission == "routine" {
			meta["target_resource"] = g.TargetResource
			meta["allowed_resources"] = g.AllowedResources
			meta["allowed_increments"] = g.AllowedIncrements
			meta["description_edits"] = g.DescriptionEdits
			meta["policy_version"] = g.PolicyVersion
		}
		intent := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": g.ID, "title": "Scoped authority grant", "meta": meta}}
		guard := func(call context.Context, req kernel.ApplyRequest, p domain.Plan) error {
			current := clock()
			q, e := scoped(call, tenant, "people.grant", current)
			if e != nil || q.Participant != owner || req.ActorID != owner || len(p.Expanded) != 1 || p.Expanded[0].Kind != domain.ChangeCreateNode || p.Expanded[0].Payload["node_id"] != g.ID || !current.Before(*until) || !current.Before(g.EffectiveUntil) {
				return fmt.Errorf("grant scope denied")
			}
			return nil
		}
		var err error
		op, err = appendIntent(c, people, actor.Participant, intent, guard)
		return err
	})
	return op, e
}

// CheckGrant evaluates a durable grant at a specified instant; future grants are
// not active early and revocation/expiry are checked on every invocation.
// CheckGrant evaluates using the latest recorded Ledger position.
func CheckGrant(ctx context.Context, people *store.PostgresStore, id, actor, permission, target string, at time.Time) (bool, error) {
	if people == nil {
		return false, fmt.Errorf("People Ledger unavailable")
	}
	position, err := people.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		return false, err
	}
	return CheckGrantAt(ctx, people, id, actor, permission, target, position, at)
}

// CheckGrantAt separates what had been recorded at a Ledger position from the
// instant when authority is evaluated. An unknown grant is an error, not denial
// evidence; revocation is effective at its explicitly recorded time.
func CheckGrantAt(ctx context.Context, people *store.PostgresStore, id, actor, permission, target string, knownPosition int64, effectiveAt time.Time) (bool, error) {
	// Scoped Product observation must also check the Product and purpose.
	// Refuse the generic Ledger-wide checker to prevent callers from silently
	// discarding those constraints.
	if permission == "observe-product" || permission == "observe-entity" || permission == "observe-decision" || permission == "observe-material-metadata" || permission == "observe-material-content" || permission == "observe-product-contribution" || permission == "renew-scoped-credential" {
		return false, fmt.Errorf("scoped observation parameters required")
	}
	return checkGrantAt(ctx, people, id, actor, permission, target, knownPosition, effectiveAt)
}

func checkGrantAt(ctx context.Context, people *store.PostgresStore, id, actor, permission, target string, knownPosition int64, effectiveAt time.Time) (bool, error) {
	if people == nil || knownPosition < 0 || effectiveAt.IsZero() {
		return false, fmt.Errorf("invalid temporal authority query")
	}
	latest, err := people.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		return false, err
	}
	if knownPosition > latest {
		return false, fmt.Errorf("knowledge position beyond retained history")
	}
	tx, err := people.OpenTx(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	n, err := tx.GetNode(ctx, id, knownPosition)
	if err != nil {
		return false, err
	}
	m := n.Meta
	if field(m, "kind") != "authority-grant" || field(m, "subject") != actor || field(m, "permission") != permission || field(m, "target_ledger") != target {
		return false, nil
	}
	status := field(m, "status")
	if status == "revoked" {
		revoked, err := time.Parse(time.RFC3339Nano, field(m, "revoked_at"))
		if err != nil {
			return false, err
		}
		if !effectiveAt.Before(revoked) {
			return false, nil
		}
	} else if status != "active" {
		return false, nil
	}
	from, err := time.Parse(time.RFC3339Nano, field(m, "effective_from"))
	if err != nil {
		return false, err
	}
	until, err := time.Parse(time.RFC3339Nano, field(m, "effective_until"))
	if err != nil {
		return false, err
	}
	return !effectiveAt.Before(from) && effectiveAt.Before(until), nil
}

// Approve appends a Decision before execution. It requires a current explicit
// People approval grant scoped to the target Ledger and a verified participant.
// ReadPolicy derives the policy from the immutable genesis-owner Ledger history.
// No independent SQL policy table is a source of authority.
func ReadPolicy(ctx context.Context, people *store.PostgresStore) (ApprovalPolicy, error) {
	if people == nil {
		return ApprovalPolicy{}, fmt.Errorf("People authority unavailable")
	}
	var owner string
	if err := store.Connection(ctx, people.DB()).QueryRowContext(ctx, `SELECT owner_id FROM garden_genesis WHERE singleton=true AND ledger_id='people'`).Scan(&owner); err != nil {
		return ApprovalPolicy{}, err
	}
	n, err := node(ctx, people, owner)
	if err != nil {
		return ApprovalPolicy{}, err
	}
	if field(n.Meta, "kind") != "genesis-owner" {
		return ApprovalPolicy{}, fmt.Errorf("invalid genesis policy owner")
	}
	distinct, ok := n.Meta["require_distinct_approver_executor"].(bool)
	if !ok {
		return ApprovalPolicy{}, fmt.Errorf("genesis policy unavailable")
	}
	return ApprovalPolicy{RequireDistinctApproverExecutor: distinct}, nil
}

type ApprovalPolicy struct{ RequireDistinctApproverExecutor bool }

func Approve(ctx context.Context, people, decisions *store.PostgresStore, tenant, actorGrant, target, id, planID, planHash, executor, executionGrant string, expires time.Time, clock func() time.Time) (*domain.Operation, error) {
	return ApproveWithPolicy(ctx, people, decisions, tenant, actorGrant, target, id, planID, planHash, executor, executionGrant, expires, ApprovalPolicy{}, clock)
}

// ApproveWithPolicy supports separation of duties when the domain requires it.
func ApproveWithPolicy(ctx context.Context, people, decisions *store.PostgresStore, tenant, actorGrant, target, id, planID, planHash, executor, executionGrant string, expires time.Time, approvalPolicy ApprovalPolicy, clock func() time.Time) (*domain.Operation, error) {
	if clock == nil {
		return nil, fmt.Errorf("clock unavailable")
	}
	now := clock()
	actor, e := scoped(ctx, tenant, "decision.approve", now)
	if e != nil || decisions == nil || id == "" || target == "" || planID == "" || planHash == "" || executor == "" || executionGrant == "" || !expires.After(now) {
		return nil, fmt.Errorf("approval denied")
	}
	configured, err := ReadPolicy(ctx, people)
	if err != nil {
		return nil, fmt.Errorf("governance policy unavailable")
	}
	if (configured.RequireDistinctApproverExecutor || approvalPolicy.RequireDistinctApproverExecutor) && actor.Participant == executor {
		return nil, fmt.Errorf("policy requires a distinct approver")
	}
	allowed, e := CheckGrant(ctx, people, actorGrant, actor.Participant, "approve", target, now)
	if e != nil || !allowed {
		return nil, fmt.Errorf("approval authority unavailable or denied")
	}
	meta := map[string]interface{}{"kind": "plan-approval", "outcome": "approved", "plan_id": planID, "plan_hash": planHash, "approver": actor.Participant, "executor": executor, "authority_version": executionGrant, "target_ledger": target, "approval_grant": actorGrant, "expires_at": expires.UTC().Format(time.RFC3339Nano)}
	intent := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": "Approved plan", "meta": meta}}
	guard := func(call context.Context, req kernel.ApplyRequest, p domain.Plan) error {
		current := clock()
		q, e := scoped(call, tenant, "decision.approve", current)
		if e != nil || q.Participant != actor.Participant || req.ActorID != actor.Participant || len(p.Expanded) != 1 || p.Expanded[0].Kind != domain.ChangeCreateNode || p.Expanded[0].Payload["node_id"] != id || !current.Before(expires) {
			return fmt.Errorf("approval scope denied")
		}
		configured, err := ReadPolicy(call, people)
		if err != nil || (configured.RequireDistinctApproverExecutor && actor.Participant == executor) {
			return fmt.Errorf("governance policy denied")
		}
		ok, e := CheckGrant(call, people, actorGrant, actor.Participant, "approve", target, current)
		if e != nil || !ok {
			return fmt.Errorf("approval authority revoked")
		}
		return nil
	}
	return appendDecisionIntent(ctx, decisions, tenant, actor.Participant, intent, guard)
}

// RevokeGrant appends a lifecycle amendment under the same bounded founding
// authority; old grant state remains queryable in Kernel history.
func RevokeGrant(ctx context.Context, people *store.PostgresStore, tenant, id string, clock func() time.Time) (*domain.Operation, error) {
	if clock == nil {
		return nil, fmt.Errorf("clock unavailable")
	}
	now := clock()
	actor, e := scoped(ctx, tenant, "people.grant", now)
	if e != nil || people == nil || id == "" {
		return nil, fmt.Errorf("revocation denied")
	}
	var op *domain.Operation
	e = people.InWriteTransaction(ctx, func(c context.Context) error {
		var owner, genTenant, genesisLedger string
		var until *time.Time
		if e := store.Connection(c, people.DB()).QueryRowContext(c, `SELECT owner_id,tenant_id,ledger_id,authority_until FROM garden_genesis WHERE singleton=true`).Scan(&owner, &genTenant, &genesisLedger, &until); e != nil {
			return e
		}
		if until == nil || owner != actor.Participant || genTenant != tenant || genesisLedger != "people" || !now.Before(*until) {
			return fmt.Errorf("founding authority expired")
		}
		n, e := node(c, people, id)
		if e != nil {
			return e
		}
		if field(n.Meta, "kind") != "authority-grant" || field(n.Meta, "status") != "active" {
			return fmt.Errorf("grant not active")
		}
		n.Meta["status"] = "revoked"
		n.Meta["revoked_at"] = now.UTC().Format(time.RFC3339Nano)
		intent := domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": id, "title": n.Title, "meta": n.Meta}}
		guard := func(call context.Context, req kernel.ApplyRequest, p domain.Plan) error {
			current := clock()
			q, e := scoped(call, tenant, "people.grant", current)
			if e != nil || q.Participant != owner || req.ActorID != owner || len(p.Expanded) != 1 || p.Expanded[0].Kind != domain.ChangeAmendNode || p.Expanded[0].Payload["node_id"] != id || !current.Before(*until) {
				return fmt.Errorf("revocation denied")
			}
			return nil
		}
		var err error
		op, err = appendIntent(c, people, owner, intent, guard)
		return err
	})
	return op, e
}

// ManageGrant creates, amends, or revokes a grant under a currently valid,
// Ledger-scoped manager grant. Issued grants are independent, explicitly
// revocable facts; revoking a manager does not silently erase earlier grants.
// This reference policy imposes a 30-day maximum grant lifetime.
func ManageGrant(ctx context.Context, people *store.PostgresStore, tenant, managerGrant, action string, g Grant, clock func() time.Time) (*domain.Operation, error) {
	if clock == nil || people == nil {
		return nil, fmt.Errorf("governance unavailable")
	}
	now := clock()
	actor, e := scoped(ctx, tenant, "people.grant", now)
	if e != nil || g.ID == "" || g.TargetLedger == "" || (action != "create" && action != "amend" && action != "revoke") {
		return nil, fmt.Errorf("management denied")
	}
	var result *domain.Operation
	e = people.InWriteTransaction(ctx, func(c context.Context) error {
		allowed, err := CheckGrant(c, people, managerGrant, actor.Participant, "manage", g.TargetLedger, clock())
		if err != nil || !allowed {
			return fmt.Errorf("manager authority denied")
		}
		var intent domain.Intent
		if action == "create" {
			if g.Permission == "routine" && (g.TargetResource == "" || g.PolicyVersion == "" || len(g.AllowedResources) == 0 || len(g.AllowedIncrements) == 0 || !validDescriptionEdits(g.DescriptionEdits)) {
				return fmt.Errorf("routine scope required")
			}
			if g.Permission == "observe-product" {
				if g.TargetLedger != "product" || strings.TrimSpace(g.TargetResource) != g.TargetResource || g.TargetResource == "" || g.TargetResource == "*" || len(g.TargetResource) > 512 || strings.TrimSpace(g.Purpose) != g.Purpose || g.Purpose == "" || g.Purpose == "*" || len(g.Purpose) > 256 || len(g.DescriptionEdits) != 0 {
					return fmt.Errorf("Product observation scope required")
				}
				switch g.PolicyVersion {
				case ProductObservationPolicyVersion:
					if len(g.AllowedResources) != 0 || len(g.AllowedIncrements) != 0 {
						return fmt.Errorf("Product observation scope required")
					}
				case ProductSubtreeObservationPolicyVersion:
					if len(g.AllowedResources) != 1 || strings.TrimSpace(g.AllowedResources[0]) != g.AllowedResources[0] || g.AllowedResources[0] == "" || g.AllowedResources[0] == "*" || len(g.AllowedResources[0]) > 512 || len(g.AllowedIncrements) > 1 || (len(g.AllowedIncrements) == 1 && g.AllowedIncrements[0] != "contains") {
						return fmt.Errorf("Product subtree observation scope required")
					}
				default:
					return fmt.Errorf("unsupported Product observation policy")
				}
			}
			if g.Permission == "observe-entity" && (g.TargetLedger != "organisation" || strings.TrimSpace(g.TargetResource) != g.TargetResource || g.TargetResource == "" || g.TargetResource == "*" || len(g.TargetResource) > 512 || strings.TrimSpace(g.Purpose) != g.Purpose || g.Purpose == "" || g.Purpose == "*" || len(g.Purpose) > 256 || g.PolicyVersion != OrganisationEntityObservationPolicyVersion || len(g.AllowedResources) != 0 || len(g.AllowedIncrements) != 0 || len(g.DescriptionEdits) != 0) {
				return fmt.Errorf("Organisation entity observation scope required")
			}
			if g.Permission == "observe-decision" && !validDecisionObservationGrant(g) {
				return fmt.Errorf("Decision observation scope required")
			}
			if g.Permission == "observe-material-metadata" && !validScopedResourceObservationGrant(g, MaterialMetadataObservationPolicyVersion) {
				return fmt.Errorf("Material metadata observation scope required")
			}
			if g.Permission == "observe-material-content" && !validScopedResourceObservationGrant(g, MaterialContentObservationPolicyVersion) {
				return fmt.Errorf("Material content observation scope required")
			}
			if g.Permission == "observe-product-contribution" && !validScopedResourceObservationGrant(g, ProductContributionObservationPolicyVersion) {
				return fmt.Errorf("Product contribution observation scope required")
			}
			if g.Permission == "renew-scoped-credential" && !validScopedRenewalGrant(g) {
				return fmt.Errorf("scoped credential renewal policy required")
			}
			if g.Subject == "" || (g.Permission != "manage" && g.Permission != "approve" && g.Permission != "execute" && g.Permission != "observe" && g.Permission != "observe-product" && g.Permission != "observe-entity" && g.Permission != "observe-decision" && g.Permission != "observe-material-metadata" && g.Permission != "observe-material-content" && g.Permission != "observe-product-contribution" && g.Permission != "renew-scoped-credential" && g.Permission != "routine") || !g.EffectiveFrom.Before(g.EffectiveUntil) || !g.EffectiveUntil.After(now) || g.EffectiveUntil.After(now.Add(30*24*time.Hour)) {
				return fmt.Errorf("invalid bounded grant")
			}
			meta := map[string]interface{}{"kind": "authority-grant", "subject": g.Subject, "permission": g.Permission, "target_ledger": g.TargetLedger, "effective_from": g.EffectiveFrom.UTC().Format(time.RFC3339Nano), "effective_until": g.EffectiveUntil.UTC().Format(time.RFC3339Nano), "status": "active", "grantor": actor.Participant, "granting_authority": managerGrant}
			if g.Permission == "routine" {
				meta["target_resource"] = g.TargetResource
				meta["allowed_resources"] = g.AllowedResources
				meta["allowed_increments"] = g.AllowedIncrements
				meta["description_edits"] = g.DescriptionEdits
				meta["policy_version"] = g.PolicyVersion
			}
			if g.Permission == "observe-product" {
				meta["target_resource"] = g.TargetResource
				meta["purpose"] = g.Purpose
				meta["policy_version"] = g.PolicyVersion
				if g.PolicyVersion == ProductSubtreeObservationPolicyVersion {
					meta["allowed_resources"] = g.AllowedResources
					meta["allowed_increments"] = append([]string{}, g.AllowedIncrements...)
				}
			}
			if g.Permission == "observe-entity" {
				meta["target_resource"] = g.TargetResource
				meta["purpose"] = g.Purpose
				meta["policy_version"] = g.PolicyVersion
			}
			if g.Permission == "observe-decision" {
				meta["target_resource"] = g.TargetResource
				meta["purpose"] = g.Purpose
				meta["policy_version"] = g.PolicyVersion
			}
			if g.Permission == "observe-material-metadata" || g.Permission == "observe-material-content" || g.Permission == "observe-product-contribution" {
				meta["target_resource"] = g.TargetResource
				meta["purpose"] = g.Purpose
				meta["policy_version"] = g.PolicyVersion
				meta["allowed_resources"] = g.AllowedResources
			}
			if g.Permission == "renew-scoped-credential" {
				meta["target_resource"] = g.TargetResource
				meta["purpose"] = g.Purpose
				meta["policy_version"] = g.PolicyVersion
				meta["allowed_resources"] = g.AllowedResources
				meta["allowed_increments"] = g.AllowedIncrements
			}
			intent = domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": g.ID, "title": "Scoped authority grant", "meta": meta}}
		} else {
			n, err := node(c, people, g.ID)
			if err != nil {
				return err
			}
			if field(n.Meta, "kind") != "authority-grant" || field(n.Meta, "status") != "active" || field(n.Meta, "target_ledger") != g.TargetLedger {
				return fmt.Errorf("grant not manageable")
			}
			if action == "revoke" {
				n.Meta["status"] = "revoked"
				n.Meta["revoked_at"] = now.UTC().Format(time.RFC3339Nano)
			} else {
				if !g.EffectiveFrom.Before(g.EffectiveUntil) || !g.EffectiveUntil.After(now) || g.EffectiveUntil.After(now.Add(30*24*time.Hour)) {
					return fmt.Errorf("invalid bounded amendment")
				}
				if g.DescriptionEdits != nil {
					if field(n.Meta, "permission") != "routine" || !validDescriptionEdits(g.DescriptionEdits) {
						return fmt.Errorf("invalid description edit scope")
					}
					n.Meta["description_edits"] = g.DescriptionEdits
				}
				n.Meta["effective_from"] = g.EffectiveFrom.UTC().Format(time.RFC3339Nano)
				n.Meta["effective_until"] = g.EffectiveUntil.UTC().Format(time.RFC3339Nano)
			}
			n.Meta["amended_by"] = actor.Participant
			n.Meta["management_authority"] = managerGrant
			intent = domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": g.ID, "title": n.Title, "meta": n.Meta}}
		}
		guard := func(call context.Context, req kernel.ApplyRequest, p domain.Plan) error {
			current := clock()
			q, e := scoped(call, tenant, "people.grant", current)
			if e != nil || q.Participant != actor.Participant || req.ActorID != actor.Participant || len(p.Expanded) != 1 || p.Expanded[0].Payload["node_id"] != g.ID {
				return fmt.Errorf("management denied")
			}
			if action != "revoke" && !current.Before(g.EffectiveUntil) {
				return fmt.Errorf("grant expired before apply")
			}
			ok, e := CheckGrant(call, people, managerGrant, actor.Participant, "manage", g.TargetLedger, current)
			if e != nil || !ok {
				return fmt.Errorf("manager authority revoked")
			}
			return nil
		}
		result, err = appendIntent(c, people, actor.Participant, intent, guard)
		return err
	})
	return result, e
}

// Observe reads an actual authoritative operation and appends a separate
// Decision-owned observation only under a current, target-scoped observe grant.
// It does not make the cross-Ledger steps atomic.
func Observe(ctx context.Context, people, decisions, targetStore *store.PostgresStore, tenant, grantID, targetLedger, id, planID, planHash, operationID string, clock func() time.Time) (*domain.Operation, error) {
	if clock == nil || people == nil || decisions == nil || targetStore == nil || id == "" || planID == "" || planHash == "" || operationID == "" {
		return nil, fmt.Errorf("observation unavailable")
	}
	now := clock()
	actor, err := scoped(ctx, tenant, "decision.observe", now)
	if err != nil {
		return nil, err
	}
	allowed, err := CheckGrant(ctx, people, grantID, actor.Participant, "observe", targetLedger, now)
	if err != nil || !allowed {
		return nil, fmt.Errorf("observation authority denied")
	}
	var seq int64
	if err = targetStore.DB().QueryRowContext(ctx, `SELECT seq FROM operations WHERE plan_id=$1`, planID).Scan(&seq); err != nil {
		return nil, fmt.Errorf("effect unavailable")
	}
	tx, err := targetStore.OpenTx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	op, err := tx.GetOperation(ctx, seq)
	if err != nil {
		return nil, err
	}
	if op.ID != operationID || op.PlanID != planID || op.PlanHash != planHash {
		return nil, fmt.Errorf("observed effect mismatch")
	}
	// Verify the exact historical projection associated with this operation.
	if len(op.Changes) != 1 {
		return nil, fmt.Errorf("unsupported observation type")
	}
	change := op.Changes[0]
	observedType := ""
	switch change.Kind {
	case domain.ChangeCreateNode, domain.ChangeAmendNode:
		idValue, _ := change.Payload["node_id"].(string)
		title, _ := change.Payload["title"].(string)
		plannedMeta, _ := change.Payload["meta"].(map[string]interface{})
		actual, err := tx.GetNode(ctx, idValue, op.Seq)
		if err != nil || actual.Title != title || !reflect.DeepEqual(actual.Meta, plannedMeta) {
			return nil, fmt.Errorf("observed state differs from planned effect")
		}
		observedType = "historical-node-state"
	case domain.ChangeCreateLink:
		idValue, _ := change.Payload["link_id"].(string)
		from, _ := change.Payload["from_node_id"].(string)
		to, _ := change.Payload["to_node_id"].(string)
		kind, _ := change.Payload["type"].(string)
		plannedMeta, _ := change.Payload["meta"].(map[string]interface{})
		actual, err := tx.GetLink(ctx, idValue, op.Seq)
		if err != nil || actual.FromNodeID != from || actual.ToNodeID != to || actual.Type != kind || !reflect.DeepEqual(actual.NamespaceID, change.NamespaceID) || !reflect.DeepEqual(actual.Meta, plannedMeta) {
			return nil, fmt.Errorf("observed state differs from planned effect")
		}
		observedType = "historical-link-state"
	default:
		return nil, fmt.Errorf("unsupported observation type")
	}

	meta := map[string]interface{}{"kind": "observed-outcome", "plan_id": planID, "plan_hash": planHash, "effect_operation": operationID, "target_ledger": targetLedger, "observed_by": actor.Participant, "observation_authority": grantID, "observed_type": observedType}
	intent := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": "Observed authoritative effect", "meta": meta}}
	guard := func(call context.Context, req kernel.ApplyRequest, p domain.Plan) error {
		current := clock()
		q, e := scoped(call, tenant, "decision.observe", current)
		if e != nil || q.Participant != actor.Participant || req.ActorID != actor.Participant || len(p.Expanded) != 1 || p.Expanded[0].Kind != domain.ChangeCreateNode || p.Expanded[0].Payload["node_id"] != id {
			return fmt.Errorf("observation denied")
		}
		ok, e := CheckGrant(call, people, grantID, actor.Participant, "observe", targetLedger, current)
		if e != nil || !ok {
			return fmt.Errorf("observation authority revoked")
		}
		return nil
	}
	return appendDecisionIntent(ctx, decisions, tenant, actor.Participant, intent, guard)
}

// ResolveRoutineGrant verifies current grant authority and returns its recorded scope.
func ResolveRoutineGrant(ctx context.Context, people *store.PostgresStore, id, actor, target string, at time.Time) (Grant, error) {
	if people == nil {
		return Grant{}, fmt.Errorf("routine authority unavailable")
	}
	position, err := people.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		return Grant{}, err
	}
	ok, err := CheckGrantAt(ctx, people, id, actor, "routine", target, position, at)
	if err != nil || !ok {
		return Grant{}, fmt.Errorf("routine authority unavailable or denied")
	}
	tx, err := people.OpenTx(ctx)
	if err != nil {
		return Grant{}, err
	}
	defer tx.Rollback()
	n, err := tx.GetNode(ctx, id, position)
	if err != nil {
		return Grant{}, err
	}
	raw, ok := n.Meta["allowed_resources"].([]interface{})
	if !ok || len(raw) == 0 {
		return Grant{}, fmt.Errorf("routine scope unavailable")
	}
	result := Grant{ID: id, Subject: actor, Permission: "routine", TargetLedger: target, TargetResource: field(n.Meta, "target_resource"), PolicyVersion: field(n.Meta, "policy_version"), RecordedPosition: position}
	for _, value := range raw {
		item, ok := value.(string)
		if !ok || item == "" {
			return Grant{}, fmt.Errorf("invalid routine scope")
		}
		result.AllowedResources = append(result.AllowedResources, item)
	}
	rawIncrements, ok := n.Meta["allowed_increments"].([]interface{})
	if !ok || len(rawIncrements) == 0 {
		return Grant{}, fmt.Errorf("routine increment scope unavailable")
	}
	for _, value := range rawIncrements {
		item, ok := value.(string)
		if !ok || item == "" {
			return Grant{}, fmt.Errorf("invalid routine increment scope")
		}
		result.AllowedIncrements = append(result.AllowedIncrements, item)
	}
	if raw, exists := n.Meta["description_edits"]; exists && raw != nil {
		encoded, err := json.Marshal(raw)
		if err != nil || json.Unmarshal(encoded, &result.DescriptionEdits) != nil || !validDescriptionEdits(result.DescriptionEdits) {
			return Grant{}, fmt.Errorf("invalid description edit scope")
		}
	}
	if result.TargetResource == "" || result.PolicyVersion == "" {
		return Grant{}, fmt.Errorf("routine scope unavailable")
	}
	return result, nil
}
