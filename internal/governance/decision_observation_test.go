package governance

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDecisionObservationGrantRequiresExactPolicyAndResource(t *testing.T) {
	valid := Grant{Permission: "observe-decision", TargetLedger: "decision", TargetResource: "decision:one", Purpose: "review", PolicyVersion: DecisionObservationPolicyVersion}
	tests := []struct {
		name string
		edit func(*Grant)
	}{
		{"other ledger", func(g *Grant) { g.TargetLedger = "product" }},
		{"empty resource", func(g *Grant) { g.TargetResource = "" }},
		{"wildcard resource", func(g *Grant) { g.TargetResource = "*" }},
		{"padded resource", func(g *Grant) { g.TargetResource = " decision:one" }},
		{"empty purpose", func(g *Grant) { g.Purpose = "" }},
		{"wildcard purpose", func(g *Grant) { g.Purpose = "*" }},
		{"other policy", func(g *Grant) { g.PolicyVersion = ProductObservationPolicyVersion }},
		{"broad resources", func(g *Grant) { g.AllowedResources = []string{"decision:one"} }},
		{"implicit traversal", func(g *Grant) { g.AllowedIncrements = []string{"contains"} }},
		{"description edits", func(g *Grant) { g.DescriptionEdits = []DescriptionEdit{{WorkID: "work:one"}} }},
	}
	if !validDecisionObservationGrant(valid) {
		t.Fatal("valid exact Decision scope rejected")
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := valid
			tc.edit(&g)
			if validDecisionObservationGrant(g) {
				t.Fatal("invalid Decision scope accepted")
			}
		})
	}
}

func TestGenericGrantCheckerRejectsDecisionObservationPermission(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	if _, err := CheckGrantAt(context.Background(), nil, "grant:decision", "software:reader", "observe-decision", "decision", 1, now); err == nil || !strings.Contains(err.Error(), "scoped observation parameters required") {
		t.Fatalf("generic checker accepted scoped Decision permission: %v", err)
	}
}

func TestDecisionCredentialScopeIsTargetSpecific(t *testing.T) {
	if !allowedTargetScope(decisionObservationScope, "decision") {
		t.Fatal("exact Decision observation scope rejected")
	}
	for _, tc := range []struct{ scope, target string }{
		{"ledger.observe-decision:decision", "product"},
		{"ledger.observe-decision:decision", "organisation"},
		{"ledger.observe-product:product", "decision"},
		{"ledger.observe-entity:organisation", "decision"},
		{"ledger.observe-decision:product", "product"},
	} {
		if allowedTargetScope(tc.scope, tc.target) {
			t.Fatalf("scope %q accepted for target %q", tc.scope, tc.target)
		}
	}
	scopes, err := bindingScopes([]string{decisionObservationScope}, "decision")
	if err != nil || len(scopes) != 1 || scopes[0] != decisionObservationScope {
		t.Fatalf("identity binding rejected exact Decision scope: %v %v", scopes, err)
	}
	if _, err = bindingScopes([]string{decisionObservationScope}, "product"); err == nil {
		t.Fatal("identity binding accepted Decision scope for Product")
	}
}

func TestResolveDecisionObservationGrantRejectsIncompleteInput(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name                         string
		id, actor, decision, purpose string
		at                           time.Time
	}{
		{"missing grant", "", "software:reader", "decision:one", "review", now},
		{"missing actor", "grant:one", "", "decision:one", "review", now},
		{"missing decision", "grant:one", "software:reader", "", "review", now},
		{"missing purpose", "grant:one", "software:reader", "decision:one", "", now},
		{"missing time", "grant:one", "software:reader", "decision:one", "review", time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ResolveDecisionObservationGrant(context.Background(), nil, tc.id, tc.actor, tc.decision, tc.purpose, tc.at); !errors.Is(err, ErrDecisionObservationUnavailable) {
				t.Fatalf("error=%v, want unavailable", err)
			}
		})
	}
}
