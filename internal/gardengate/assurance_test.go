package gardengate

import (
	"testing"
	"time"
)

func TestAssuranceSelectionNeverFallsBack(t *testing.T) {
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	p := AssurancePolicy{ID: "policy:observed", Profile: ObservedAuthority, Action: "apply", Target: "product", MaxObservationAge: time.Minute, MaxInFlight: time.Minute, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Hour)}
	e := AssuranceEvidence{PolicyID: p.ID, Profile: p.Profile, Action: p.Action, Target: p.Target, PlanID: "plan:1", PlanHash: "sha256:1", EvaluatedAt: now, CommitBefore: now.Add(30 * time.Second), Sources: []AuthorityObservation{{Ledger: "people", Position: 3, ObservedAt: now}, {Ledger: "decision", Position: 4, ObservedAt: now}}}
	if err := p.ValidateSelection(e, now, map[AssuranceProfile]bool{ObservedAuthority: true}); err != nil {
		t.Fatal(err)
	}
	for _, profile := range []AssuranceProfile{BoundedExactEffectAuthority, CoordinatedAuthority, "unknown"} {
		q := p
		q.Profile = profile
		e2 := e
		e2.Profile = profile
		if q.ValidateSelection(e2, now, map[AssuranceProfile]bool{ObservedAuthority: true}) == nil {
			t.Fatalf("unsupported profile %q accepted", profile)
		}
	}
	for _, change := range []func(*AssuranceEvidence){func(v *AssuranceEvidence) { v.PlanHash = "" }, func(v *AssuranceEvidence) { v.Profile = CoordinatedAuthority }, func(v *AssuranceEvidence) { v.CommitBefore = now.Add(2 * time.Minute) }, func(v *AssuranceEvidence) {
		v.Sources = []AuthorityObservation{{Ledger: "people", Position: 1, ObservedAt: now.Add(-2 * time.Minute)}}
	}, func(v *AssuranceEvidence) { v.Sources = append(v.Sources, v.Sources[0]) }} {
		bad := e
		bad.Sources = append([]AuthorityObservation(nil), e.Sources...)
		change(&bad)
		if p.ValidateSelection(bad, now, map[AssuranceProfile]bool{ObservedAuthority: true}) == nil {
			t.Fatal("invalid assurance accepted")
		}
	}
}
