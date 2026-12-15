package gardengate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
)

type lifecyclePolicyFunc func(context.Context, auth.Principal, LifecycleRequest, time.Time) (LifecycleDecision, error)

func (f lifecyclePolicyFunc) EvaluateLifecycle(ctx context.Context, p auth.Principal, r LifecycleRequest, at time.Time) (LifecycleDecision, error) {
	return f(ctx, p, r, at)
}

func TestLifecycleGateUsesAuthenticatedActorAndCurrentPolicy(t *testing.T) {
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := auth.Principal{Subject: "subject", Participant: "participant:one", Tenant: "tenant", Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.plan"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, err := auth.SignEd25519(p, priv)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := (auth.Verifier{PublicKey: pub, Issuer: p.Issuer, Audience: p.Audience, Now: func() time.Time { return now }}).Authenticate(context.Background(), token, "ledger.plan")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	policy := lifecyclePolicyFunc(func(_ context.Context, actual auth.Principal, r LifecycleRequest, at time.Time) (LifecycleDecision, error) {
		calls++
		if actual.Participant != p.Participant || r.Target != "tool:example" || r.Purpose != "review" || r.Delegation != "delegation:one" {
			t.Fatal("policy did not receive exact request and authenticated principal")
		}
		if r.Action == Cancel {
			return LifecycleDecision{Outcome: LifecycleDeny}, nil
		}
		return LifecycleDecision{Outcome: LifecycleAllow, DecisionRef: "decision:one", AuthorityRef: "grant:one", PolicyRef: "policy:one", EvaluatedAt: at, ValidUntil: at.Add(30 * time.Second)}, nil
	})
	gate := LifecycleGate{Tenant: "tenant", Policy: policy, Now: func() time.Time { return now }}
	req := LifecycleRequest{Actor: p.Participant, Tenant: p.Tenant, Action: Inspect, Target: "tool:example", Purpose: "review", Delegation: "delegation:one"}
	d, err := gate.Evaluate(ctx, req)
	if err != nil || d.Outcome != LifecycleAllow {
		t.Fatalf("valid request: %+v %v", d, err)
	}
	req.Actor = "participant:other"
	if _, err = gate.Evaluate(ctx, req); err == nil || calls != 1 {
		t.Fatal("spoofed actor reached policy")
	}
	req.Actor = p.Participant
	req.Action = Cancel
	d, err = gate.Evaluate(ctx, req)
	if err != nil || d.Outcome != LifecycleDeny {
		t.Fatalf("denial: %+v %v", d, err)
	}
	req.Action = Inspect
	gate.Policy = lifecyclePolicyFunc(func(context.Context, auth.Principal, LifecycleRequest, time.Time) (LifecycleDecision, error) {
		return LifecycleDecision{}, errors.New("authority offline")
	})
	if _, err = gate.Evaluate(ctx, req); !errors.Is(err, ErrLifecycleUnavailable) {
		t.Fatalf("outage: %v", err)
	}
	gate.Policy = lifecyclePolicyFunc(func(context.Context, auth.Principal, LifecycleRequest, time.Time) (LifecycleDecision, error) {
		return LifecycleDecision{Outcome: LifecycleAllow}, nil
	})
	if _, err = gate.Evaluate(ctx, req); !errors.Is(err, ErrLifecycleUnavailable) {
		t.Fatalf("unbounded allow: %v", err)
	}
}
