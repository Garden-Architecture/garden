package kernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/store"
	"github.com/google/uuid"
)

// Service orchestrates generic plan and apply mechanics.
type Service interface {
	Plan(ctx context.Context, req PlanRequest) (*domain.Plan, error)
	Apply(ctx context.Context, req ApplyRequest) (*domain.Operation, error)
}

// LegacyPlanFenceStore identifies the store whose writers use this Kernel's
// exact whole-Ledger stale-basis rule. It is not proof about other processes,
// database credentials, a restore or a future Plan-basis version.
func (s *service) LegacyPlanFenceStore() store.Store { return s.store }

var ErrPlanPositionChanged = errors.New("plan position changed")

// PlanRequest is the HTTP-facing plan input.
type PlanRequest struct {
	ActorID          string
	Capabilities     []string
	NamespaceID      *string
	AsOf             domain.AsOf
	ExpectedPosition *int64
	Intents          []domain.Intent
	Command          domain.CommandMetadata
}

// ApplyRequest is the HTTP-facing apply input.
type ApplyRequest struct {
	ActorID       string
	Capabilities  []string
	PlanID        string
	PlanHash      string
	ResolutionID  string
	Authorization *domain.AuthorizationEvidence // populated by trusted Gate, never by HTTP input
}

type service struct {
	store        store.Store
	planner      planner.Planner
	policyEngine policy.Engine
	authorize    AuthorizeApply
	validate     ValidateEffect
	validators   map[string]ValidateEffect
}

// AuthorizeApply is called for every execution; a missing authority denies it.
// An implementation must validate the actual actor and exact plan at the effect boundary.
type AuthorizeApply func(context.Context, ApplyRequest, domain.Plan) error

// ValidateEffect checks domain invariants against the resulting graph while the
// writer transaction is held. An error rolls back projections and history.
type ValidateEffect func(context.Context, store.Tx, domain.Plan) error

// NewServiceWithValidation composes generic mechanics with Ledger-specific rules.
func NewServiceWithValidation(st store.Store, pl planner.Planner, pe policy.Engine, authorize AuthorizeApply, validate ValidateEffect) Service {
	return &service{store: st, planner: pl, policyEngine: pe, authorize: authorize, validate: validate}
}

// NewServiceWithValidators registers domain implementations by versioned identity.
// A durable Ledger binding selects the required implementation during Apply.
func NewServiceWithValidators(st store.Store, pl planner.Planner, pe policy.Engine, authorize AuthorizeApply, validators map[string]ValidateEffect) Service {
	return &service{store: st, planner: pl, policyEngine: pe, authorize: authorize, validators: validators}
}

// NewService builds a kernel Service. This experimental service is not an HTTP boundary.
func NewService(st store.Store, pl planner.Planner, pe policy.Engine, authorize AuthorizeApply) Service {
	return &service{
		store:        st,
		planner:      pl,
		policyEngine: pe,
		authorize:    authorize,
	}
}

// Plan expands intents, evaluates policy, persists the plan record.
func (s *service) Plan(ctx context.Context, req PlanRequest) (*domain.Plan, error) {
	var result *domain.Plan
	err := s.store.InWriteTransaction(ctx, func(locked context.Context) error { var e error; result, e = s.planLocked(locked, req); return e })
	if err != nil {
		return nil, err
	}
	return result, nil
}
func (s *service) planLocked(ctx context.Context, req PlanRequest) (*domain.Plan, error) {
	if req.ExpectedPosition != nil {
		current, err := s.store.ResolveAsOf(ctx, domain.AsOf{})
		if err != nil {
			return nil, err
		}
		if current != *req.ExpectedPosition {
			return nil, ErrPlanPositionChanged
		}
	}
	if err := s.store.VerifyProjections(ctx); err != nil {
		return nil, fmt.Errorf("projection integrity: %w", err)
	}
	preq := planner.PlanRequest{
		ActorID:     req.ActorID,
		NamespaceID: req.NamespaceID,
		AsOf:        req.AsOf,
		Intents:     req.Intents,
		Command:     req.Command,
	}
	plan, err := s.planner.Plan(ctx, preq)
	if err != nil {
		return nil, err
	}

	var policyHash string
	var policySet *domain.PolicySet
	if req.NamespaceID != nil {
		ps, err := s.store.GetActivePolicySet(ctx, *req.NamespaceID)
		if err != nil {
			return nil, fmt.Errorf("get active policy set: %w", err)
		}
		policySet = ps
		if ps != nil {
			policyHash = ps.PolicyHash
		}
	}

	asofSeq, err := s.store.ResolveAsOf(ctx, req.AsOf)
	if err != nil {
		return nil, fmt.Errorf("resolve asof: %w", err)
	}

	report, err := s.policyEngine.Evaluate(ctx, policySet, plan.Expanded, req.NamespaceID, asofSeq, s.store)
	if err != nil {
		return nil, fmt.Errorf("policy evaluate: %w", err)
	}
	plan.PolicyReport = *report

	plan.ID = "plan:" + uuid.New().String()
	plan.CreatedAt = domain.Now()

	if err := plan.Validate(); err != nil {
		return nil, err
	}

	tx, err := s.store.OpenTx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if err := tx.StorePlan(ctx, *plan, policyHash); err != nil {
		return nil, fmt.Errorf("store plan: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return plan, nil
}

// Apply executes a stored plan when the hash matches.
func (s *service) Apply(ctx context.Context, req ApplyRequest) (*domain.Operation, error) {
	if req.PlanID == "" || req.PlanHash == "" {
		return nil, fmt.Errorf("plan_id and plan_hash are required")
	}

	tx, err := s.store.OpenTx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if locker, ok := tx.(interface{ LockWrites(context.Context) error }); ok {
		if err := locker.LockWrites(ctx); err != nil {
			return nil, err
		}
	}

	requiredValidator, err := tx.RequiredValidator(ctx)
	if err != nil {
		return nil, fmt.Errorf("ledger validator binding unavailable: %w", err)
	}
	validator := s.validate
	if requiredValidator != "" {
		validator = s.validators[requiredValidator]
		if validator == nil {
			return nil, fmt.Errorf("required ledger validator unavailable")
		}
	}

	if err := tx.VerifyGraphProjections(ctx); err != nil {
		return nil, fmt.Errorf("projection integrity: %w", err)
	}

	stored, err := tx.GetPlan(ctx, req.PlanID)
	if err != nil {
		return nil, fmt.Errorf("get plan: %w", err)
	}
	if stored.Hash != req.PlanHash {
		return nil, fmt.Errorf("plan hash mismatch")
	}
	if s.authorize == nil {
		return nil, fmt.Errorf("apply denied: authority unavailable")
	}
	req.Authorization = &domain.AuthorizationEvidence{}
	if err := s.authorize(ctx, req, *stored); err != nil {
		return nil, fmt.Errorf("apply denied: %w", err)
	}
	if stored.AsOfSeq == nil {
		return nil, fmt.Errorf("plan has no revision basis")
	}
	current, err := s.store.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		return nil, err
	}
	var policySet *domain.PolicySet
	var policyHash string
	if stored.NamespaceID != nil {
		policySet, err = s.store.GetActivePolicySet(ctx, *stored.NamespaceID)
		if err != nil {
			return nil, err
		}
		if policySet != nil {
			policyHash = policySet.PolicyHash
		}
	}
	contentHash, err := planner.NewHasher().HashPlan(stored.NamespaceID, stored.Intents, stored.Expanded, stored.Command, policyHash)
	if err != nil {
		return nil, err
	}
	if planner.BindPlan(contentHash, *stored.AsOfSeq, stored.ActorID, stored.Class) != stored.Hash {
		return nil, fmt.Errorf("plan contents or policy changed")
	}
	report, err := s.policyEngine.Evaluate(ctx, policySet, stored.Expanded, stored.NamespaceID, current, s.store)
	if err != nil {
		return nil, err
	}
	if report.HasDenies() {
		return nil, fmt.Errorf("apply denied by ledger policy")
	}

	applied, err := tx.IsPlanApplied(ctx, req.PlanID)
	if err != nil {
		return nil, err
	}
	if applied {
		original, err := tx.GetAppliedOperation(ctx, req.PlanID)
		if err != nil {
			return nil, err
		}
		if original.PlanID != req.PlanID || original.PlanHash != req.PlanHash || original.ActorID != req.ActorID {
			return nil, fmt.Errorf("receipt does not match authorized execution")
		}
		return original, nil
	}
	if current != *stored.AsOfSeq {
		return nil, fmt.Errorf("stale plan")
	}

	// A validator transition is a standalone, exactly approved Ledger fact.
	// Both installed versions must accept the existing authoritative graph.
	transition := len(stored.Expanded) == 1 && stored.Expanded[0].Kind == domain.ChangeActivateValidator
	if transition {
		change := stored.Expanded[0]
		from, fromOK := change.Payload["from"].(string)
		to, toOK := change.Payload["to"].(string)
		if !fromOK || !toOK || from != requiredValidator || to == "" || from == to || len(change.Payload) != 2 || req.Authorization.Kind != "approval" {
			return nil, fmt.Errorf("validator transition denied")
		}
		next := s.validators[to]
		if validator == nil || next == nil {
			return nil, fmt.Errorf("validator transition implementation unavailable")
		}
		compatibility := *stored
		compatibility.Expanded = nil
		if err := validator(ctx, tx, compatibility); err != nil {
			return nil, fmt.Errorf("current validator compatibility: %w", err)
		}
		if err := next(ctx, tx, compatibility); err != nil {
			return nil, fmt.Errorf("next validator compatibility: %w", err)
		}
	} else {
		for _, change := range stored.Expanded {
			if change.Kind == domain.ChangeActivateValidator {
				return nil, fmt.Errorf("validator transition must be standalone")
			}
		}
	}

	seq, err := s.store.GetNextSeq(ctx)
	if err != nil {
		return nil, err
	}

	for _, ch := range stored.Expanded {
		if transition {
			continue
		}
		if err := applyChange(ctx, tx, ch, seq); err != nil {
			return nil, fmt.Errorf("apply change %s: %w", ch.Kind, err)
		}
	}

	if validator != nil && !transition {
		if err := validator(ctx, tx, *stored); err != nil {
			return nil, fmt.Errorf("ledger invariant: %w", err)
		}
	}

	op := domain.Operation{
		ID:           "op:" + uuid.New().String(),
		Seq:          seq,
		OccurredAt:   domain.Now(),
		ActorID:      req.ActorID,
		Capabilities: req.Capabilities,
		PlanID:       req.PlanID,
		PlanHash:     req.PlanHash,
		Command:      stored.Command,
		Class:        stored.Class,
		ValidatorID:  requiredValidator,
		Changes:      stored.Expanded,
	}
	if req.Authorization != nil && req.Authorization.Kind != "" {
		op.Authorization = req.Authorization
	}
	if err := op.Validate(); err != nil {
		return nil, err
	}
	if err := tx.AppendOperation(ctx, &op); err != nil {
		return nil, err
	}
	if err := tx.MarkPlanApplied(ctx, req.PlanID, op.ID, seq); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &op, nil
}

func applyChange(ctx context.Context, tx store.Tx, ch domain.Change, seq int64) error {
	switch ch.Kind {
	case domain.ChangeAmendNode:
		n := domain.Node{ID: strPayload(ch.Payload, "node_id"), Title: strPayload(ch.Payload, "title"), Meta: mapPayload(ch.Payload, "meta")}
		if err := n.Validate(); err != nil {
			return err
		}
		return tx.AmendNode(ctx, n)
	case domain.ChangeAmendLink:
		l := domain.Link{ID: strPayload(ch.Payload, "link_id"), FromNodeID: strPayload(ch.Payload, "from_node_id"), ToNodeID: strPayload(ch.Payload, "to_node_id"), Type: strPayload(ch.Payload, "type"), NamespaceID: ch.NamespaceID, Meta: mapPayload(ch.Payload, "meta")}
		if err := l.Validate(); err != nil {
			return err
		}
		return tx.AmendLink(ctx, l)
	case domain.ChangeRestoreLink:
		return tx.RestoreLink(ctx, strPayload(ch.Payload, "link_id"))
	case domain.ChangeCreateNode:
		return applyCreateNode(ctx, tx, ch, seq)
	case domain.ChangeCreateLink:
		return applyCreateLink(ctx, tx, ch, seq)
	case domain.ChangeAmendMaterial:
		m, err := materialFromChange(ch)
		if err != nil {
			return err
		}
		if err = m.Validate(); err != nil {
			return err
		}
		return tx.AmendMaterial(ctx, m)
	case domain.ChangeRestoreMaterial:
		return tx.RestoreMaterial(ctx, strPayload(ch.Payload, "material_id"))
	case domain.ChangeCreateMaterial:
		return applyCreateMaterial(ctx, tx, ch, seq)
	case domain.ChangeCreateRoleAssignment:
		return applyCreateRoleAssignment(ctx, tx, ch, seq)
	case domain.ChangeRetireNode:
		id, _ := ch.Payload["node_id"].(string)
		return tx.RetireNode(ctx, id, seq)
	case domain.ChangeRetireLink:
		id, _ := ch.Payload["link_id"].(string)
		return tx.RetireLink(ctx, id, seq)
	case domain.ChangeRetireMaterial:
		id, _ := ch.Payload["material_id"].(string)
		return tx.RetireMaterial(ctx, id, seq)
	case domain.ChangeRetireRoleAssignment:
		id, _ := ch.Payload["role_assignment_id"].(string)
		return tx.RetireRoleAssignment(ctx, id, seq)
	default:
		return fmt.Errorf("unknown change kind: %s", ch.Kind)
	}
}

func applyCreateNode(ctx context.Context, tx store.Tx, ch domain.Change, seq int64) error {
	nodeID, _ := ch.Payload["node_id"].(string)
	title, _ := ch.Payload["title"].(string)
	meta, _ := ch.Payload["meta"].(map[string]interface{})
	if meta == nil {
		meta = map[string]interface{}{}
	}
	n := domain.Node{ID: nodeID, Title: title, Meta: meta}
	return tx.CreateNode(ctx, n, seq)
}

func applyCreateLink(ctx context.Context, tx store.Tx, ch domain.Change, seq int64) error {
	l := domain.Link{
		ID:         strPayload(ch.Payload, "link_id"),
		FromNodeID: strPayload(ch.Payload, "from_node_id"),
		ToNodeID:   strPayload(ch.Payload, "to_node_id"),
		Type:       strPayload(ch.Payload, "type"),
		Meta:       mapPayload(ch.Payload, "meta"),
	}
	if ch.NamespaceID != nil {
		l.NamespaceID = ch.NamespaceID
	}
	return tx.CreateLink(ctx, l, seq)
}

func materialFromChange(ch domain.Change) (domain.Material, error) {
	var size *int64
	if value, exists := ch.Payload["byte_size"]; exists && value != nil {
		bs, err := numPayloadToInt64(value)
		if err != nil {
			return domain.Material{}, err
		}
		size = &bs
	}
	var mediaType *string
	if value, exists := ch.Payload["media_type"]; exists && value != nil {
		typeName, ok := value.(string)
		if !ok {
			return domain.Material{}, fmt.Errorf("invalid media_type")
		}
		mediaType = &typeName
	}
	m := domain.Material{ID: strPayload(ch.Payload, "material_id"), NodeID: strPayload(ch.Payload, "node_id"), ContentRef: strPayload(ch.Payload, "content_ref"), MediaType: mediaType, ByteSize: size, Meta: mapPayload(ch.Payload, "meta")}

	if h, ok := ch.Payload["hash"].(string); ok && h != "" {
		m.Hash = &h
	}
	return m, nil
}
func applyCreateMaterial(ctx context.Context, tx store.Tx, ch domain.Change, seq int64) error {
	m, err := materialFromChange(ch)
	if err != nil {
		return err
	}
	if err = m.Validate(); err != nil {
		return err
	}
	return tx.CreateMaterial(ctx, m, seq)
}

func applyCreateRoleAssignment(ctx context.Context, tx store.Tx, ch domain.Change, seq int64) error {
	ra := domain.RoleAssignment{
		ID:          strPayload(ch.Payload, "role_assignment_id"),
		NodeID:      strPayload(ch.Payload, "node_id"),
		NamespaceID: strPayload(ch.Payload, "namespace_id"),
		Role:        strPayload(ch.Payload, "role"),
		Meta:        mapPayload(ch.Payload, "meta"),
	}
	return tx.CreateRoleAssignment(ctx, ra, seq)
}

func strPayload(m map[string]interface{}, key string) string {
	v, _ := m[key].(string)
	return v
}

func mapPayload(m map[string]interface{}, key string) map[string]interface{} {
	meta, _ := m[key].(map[string]interface{})
	if meta == nil {
		return map[string]interface{}{}
	}
	return meta
}

func numPayloadToInt64(v interface{}) (int64, error) {
	switch x := v.(type) {
	case float64:
		return int64(x), nil
	case json.Number:
		return x.Int64()
	case int64:
		return x, nil
	case int:
		return int64(x), nil
	default:
		return 0, fmt.Errorf("expected number, got %T", v)
	}
}
