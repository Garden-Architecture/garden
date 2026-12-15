package gardengate

import (
	"context"
	"errors"
	"fmt"
	"time"

	"garden.local/architecture/internal/auth"
)

// LifecycleAction identifies a request to the Control Authority. It is not a
// permission by itself; the configured evaluator must resolve applicable policy.
type LifecycleAction string

const (
	Initiate   LifecycleAction = "initiate"
	Propose    LifecycleAction = "propose"
	Evaluate   LifecycleAction = "evaluate"
	Plan       LifecycleAction = "plan"
	Execute    LifecycleAction = "execute"
	Continue   LifecycleAction = "continue"
	Suspend    LifecycleAction = "suspend"
	Cancel     LifecycleAction = "cancel"
	Inspect    LifecycleAction = "inspect"
	Reconcile  LifecycleAction = "reconcile"
	Recover    LifecycleAction = "recover"
	Resume     LifecycleAction = "resume"
	Retry      LifecycleAction = "retry"
	Compensate LifecycleAction = "compensate"
	Observe    LifecycleAction = "observe"
	Verify     LifecycleAction = "verify"
)

// LifecycleRequest is an inspectable request, not trusted proof of authority.
// Target and purpose are generic: they may refer to a Ledger, Tool, Talent or
// external system. Plan and attempt references are optional where inapplicable.
type LifecycleRequest struct {
	Actor, Tenant                             string
	Action                                    LifecycleAction
	Target, Purpose                           string
	PlanID, PlanHash, AttemptID               string
	Authority, Delegation, Policy, Connection string
	EffectiveAt                               *time.Time
}

type LifecycleOutcome string

const (
	LifecycleAllow       LifecycleOutcome = "allow"
	LifecycleDeny        LifecycleOutcome = "deny"
	LifecycleUnavailable LifecycleOutcome = "unavailable"
)

type LifecycleDecision struct {
	Outcome LifecycleOutcome
	// Request records what was evaluated. It is context, not an executable
	// capability; an effect boundary must independently re-evaluate authority.
	Request                 LifecycleRequest
	DecisionRef             string
	Conditions              []string
	AuthorityRef, PolicyRef string
	EvaluatedAt             time.Time
	ValidUntil              time.Time
}

// LifecyclePolicy resolves authoritative facts and returns an applicable decision.
// Its implementation is independently supplied; neither request references nor
// Runtime context are proof. A policy must enforce its own action-specific rules.
type LifecyclePolicy interface {
	EvaluateLifecycle(context.Context, auth.Principal, LifecycleRequest, time.Time) (LifecycleDecision, error)
}

var ErrLifecycleUnavailable = errors.New("lifecycle authority unavailable")

// LifecycleGate is an experimental contract, not yet composed with a Ledger
// service. It authenticates the requesting participant and delegates policy
// evaluation. Its decision is not an executable credential or a durable fact:
// the target must independently check authority and enforce conditions. This
// method does not itself effect, cancel, fence or record an action.
type LifecycleGate struct {
	Tenant string
	Policy LifecyclePolicy
	Now    func() time.Time
}

func (g LifecycleGate) Evaluate(ctx context.Context, r LifecycleRequest) (LifecycleDecision, error) {
	if g.Policy == nil || g.Now == nil || g.Tenant == "" {
		return LifecycleDecision{}, ErrLifecycleUnavailable
	}
	now := g.Now().UTC()
	p, ok := auth.FromContext(ctx)
	if !ok || p.Tenant != g.Tenant || r.Tenant != g.Tenant || p.Participant == "" || p.Participant != r.Actor || p.ExpiresAt <= now.Unix() {
		return LifecycleDecision{}, fmt.Errorf("authenticated participant required")
	}
	switch r.Action {
	case Initiate, Propose, Evaluate, Plan, Execute, Continue, Suspend, Cancel, Inspect, Reconcile, Recover, Resume, Retry, Compensate, Observe, Verify:
	default:
		return LifecycleDecision{}, fmt.Errorf("unsupported lifecycle action")
	}
	if r.Target == "" || r.Purpose == "" || (r.PlanID == "") != (r.PlanHash == "") {
		return LifecycleDecision{}, fmt.Errorf("invalid lifecycle request")
	}
	d, err := g.Policy.EvaluateLifecycle(ctx, p, r, now)
	if err != nil {
		return LifecycleDecision{}, fmt.Errorf("%w: %v", ErrLifecycleUnavailable, err)
	}
	if d.Outcome != LifecycleAllow && d.Outcome != LifecycleDeny && d.Outcome != LifecycleUnavailable {
		return LifecycleDecision{}, ErrLifecycleUnavailable
	}
	if d.Outcome == LifecycleAllow && (d.DecisionRef == "" || d.AuthorityRef == "" || d.PolicyRef == "" || d.EvaluatedAt.IsZero() || d.EvaluatedAt.After(now) || !d.ValidUntil.After(now) || d.ValidUntil.After(time.Unix(p.ExpiresAt, 0))) {
		return LifecycleDecision{}, ErrLifecycleUnavailable
	}
	d.Request = r
	return d, nil
}
