package main

import (
	"context"
	"encoding/json"
	"testing"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/planner"
)

// Exercise the real expander and wire encoding: the owner-side exact-plan
// check must accept the proposed Material and reject any changed effect.
func TestExactSyntheticMaterialPlan(t *testing.T) {
	intent := domain.Intent{Kind: domain.IntentCreateMaterial, Payload: map[string]interface{}{
		"material_id": "material:recovery-rehearsal-833cb98b59e1b5e2a5229557",
		"node_id":     "work:synthetic",
		"content_ref": "garden-material://sha256/010e222d723b0ccab078a071d5c1e62bdbe0a9c20a61dd8a93f9480a27497b2b",
		"hash":        "sha256:010e222d723b0ccab078a071d5c1e62bdbe0a9c20a61dd8a93f9480a27497b2b",
		"byte_size":   float64(61), "media_type": "text/plain; charset=utf-8", "meta": map[string]interface{}{},
	}}
	changes, err := planner.NewExpander().Expand(context.Background(), []domain.Intent{intent}, nil, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan := domain.Plan{ID: "plan:fixture", ActorID: "person:owner", Hash: "sha256:fixture", Intents: []domain.Intent{intent}, Expanded: changes}
	wire, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	var decoded domain.Plan
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatal(err)
	}
	if !validExactSyntheticPlan(&decoded, []domain.Intent{intent}) {
		t.Fatal("real serialized Material expansion rejected")
	}
	decoded.Expanded[0].Payload["node_id"] = "work:other"
	if validExactSyntheticPlan(&decoded, []domain.Intent{intent}) {
		t.Fatal("altered Material effect accepted")
	}
}
