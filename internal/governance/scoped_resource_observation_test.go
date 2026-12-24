package governance

import "testing"

func TestScopedResourceObservationGrantRequiresExactPolicyAndScope(t *testing.T) {
	valid := Grant{TargetLedger: "product", TargetResource: "material:one", Purpose: "review", PolicyVersion: MaterialMetadataObservationPolicyVersion, AllowedResources: []string{"product:one", "work:one"}}
	tests := []struct {
		name string
		edit func(*Grant)
	}{
		{"other ledger", func(g *Grant) { g.TargetLedger = "organisation" }},
		{"wildcard resource", func(g *Grant) { g.TargetResource = "*" }},
		{"wildcard purpose", func(g *Grant) { g.Purpose = "*" }},
		{"other policy", func(g *Grant) { g.PolicyVersion = MaterialContentObservationPolicyVersion }},
		{"missing node", func(g *Grant) { g.AllowedResources = []string{"product:one"} }},
		{"wildcard node", func(g *Grant) { g.AllowedResources = []string{"product:one", "*"} }},
		{"implicit traversal", func(g *Grant) { g.AllowedIncrements = []string{"contains"} }},
	}
	if !validScopedResourceObservationGrant(valid, MaterialMetadataObservationPolicyVersion) {
		t.Fatal("valid exact scope rejected")
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := valid
			tc.edit(&g)
			if validScopedResourceObservationGrant(g, MaterialMetadataObservationPolicyVersion) {
				t.Fatal("invalid scope accepted")
			}
		})
	}
}
