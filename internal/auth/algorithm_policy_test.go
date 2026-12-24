package auth

import (
	"testing"
	"time"
)

func TestAlgorithmPolicyFailsClosed(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	valid := AlgorithmPolicy{Version: "policy:v1", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Minute), TokenAlgorithms: []string{"ML-DSA-65"}}
	if err := valid.CheckTokenAlgorithm("ML-DSA-65", now); err != nil {
		t.Fatal(err)
	}
	for _, algorithm := range []string{"", "none", "RS256", "EdDSA", "ML-DSA-44"} {
		if err := valid.CheckTokenAlgorithm(algorithm, now); err == nil {
			t.Fatalf("accepted %q", algorithm)
		}
	}
	for _, p := range []AlgorithmPolicy{{}, {Version: "v1", EffectiveFrom: now, EffectiveUntil: now}, {Version: "v1", EffectiveFrom: now, EffectiveUntil: now.Add(time.Minute), Revoked: true}, {Version: "v1", EffectiveFrom: now, EffectiveUntil: now.Add(time.Minute), TokenAlgorithms: []string{"ML-DSA-65", "ML-DSA-65"}}} {
		if err := p.CheckTokenAlgorithm("ML-DSA-65", now); err == nil {
			t.Fatalf("accepted invalid policy: %+v", p)
		}
	}
	if err := valid.CheckTokenAlgorithm("ML-DSA-65", valid.EffectiveUntil); err == nil {
		t.Fatal("accepted expired policy")
	}
}
