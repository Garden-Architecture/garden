package gardengate

import (
	"errors"
	"time"
)

// AssuranceProfile selects an explicitly governed behavioural contract. A
// profile name never establishes that its guarantees are actually enforced.
type AssuranceProfile string

const (
	ObservedAuthority           AssuranceProfile = "observed"
	BoundedExactEffectAuthority AssuranceProfile = "bounded-exact-effect"
	CoordinatedAuthority        AssuranceProfile = "coordinated"
)

// AssurancePolicy must be resolved from governed authority, not constructed
// from a request. Numerical limits are Garden-specific. Selection and bounds
// do not by themselves establish cross-Ledger ordering.
type AssurancePolicy struct {
	ID                           string
	Profile                      AssuranceProfile
	Action                       string
	Target                       string
	MaxObservationAge            time.Duration
	MaxInFlight                  time.Duration
	AllowInFlightAfterRevocation bool
	EffectiveFrom                time.Time
	EffectiveUntil               time.Time
}

// AssuranceEvidence binds the selection to an exact effect and independently
// qualified observations. The source positions are not a global clock.
type AssuranceEvidence struct {
	PolicyID     string
	Profile      AssuranceProfile
	Action       string
	Target       string
	PlanID       string
	PlanHash     string
	EvaluatedAt  time.Time
	CommitBefore time.Time
	Sources      []AuthorityObservation
}

type AuthorityObservation struct {
	Ledger     string
	Position   int64
	ObservedAt time.Time
}

// ValidateSelection validates policy and evidence only. It does not perform
// the target commit or recheck authority and must not be used as proof of
// enforceable revocation ordering. The adapter must explicitly declare which
// profiles it implements; unknown or unsupported profiles never fall back.
func (p AssurancePolicy) ValidateSelection(e AssuranceEvidence, at time.Time, supported map[AssuranceProfile]bool) error {
	deny := func() error { return errors.New("assurance policy unavailable or not enforceable") }
	switch p.Profile {
	case ObservedAuthority, BoundedExactEffectAuthority, CoordinatedAuthority:
	default:
		return deny()
	}
	if !supported[p.Profile] || p.ID == "" || p.Action == "" || p.Target == "" || p.MaxObservationAge <= 0 || p.MaxInFlight <= 0 || p.EffectiveFrom.IsZero() || !p.EffectiveUntil.After(p.EffectiveFrom) || at.Before(p.EffectiveFrom) || !at.Before(p.EffectiveUntil) {
		return deny()
	}
	if e.PolicyID != p.ID || e.Profile != p.Profile || e.Action != p.Action || e.Target != p.Target || e.PlanID == "" || e.PlanHash == "" || e.EvaluatedAt.IsZero() || e.EvaluatedAt.Before(p.EffectiveFrom) || e.EvaluatedAt.After(at) || e.CommitBefore.IsZero() || !e.CommitBefore.After(at) || e.CommitBefore.After(p.EffectiveUntil) || e.CommitBefore.After(e.EvaluatedAt.Add(p.MaxInFlight)) || len(e.Sources) == 0 {
		return deny()
	}
	seen := map[string]bool{}
	for _, source := range e.Sources {
		if source.Ledger == "" || seen[source.Ledger] || source.Position < 0 || source.ObservedAt.IsZero() || source.ObservedAt.After(e.EvaluatedAt) || e.EvaluatedAt.Sub(source.ObservedAt) > p.MaxObservationAge {
			return deny()
		}
		seen[source.Ledger] = true
	}
	return nil
}
