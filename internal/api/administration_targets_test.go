package api

import "testing"

func TestOrganisationAdministrationIsExplicitlyOptIn(t *testing.T) {
	if !allowedAdministrationTarget("product", false) || allowedAdministrationTarget("organisation", false) || allowedAdministrationTarget("people", true) || !allowedAdministrationTarget("organisation", true) {
		t.Fatal("administrative target boundary changed")
	}
}

func TestDecisionAdministrationTargetIsExplicitlyOptIn(t *testing.T) {
	for _, tc := range []struct {
		target       string
		organisation bool
		decision     bool
		want         bool
	}{
		{"product", false, false, true},
		{"product", true, true, true},
		{"organisation", false, true, false},
		{"organisation", true, false, true},
		{"organisation", true, true, true},
		{"decision", false, false, false},
		{"decision", true, false, false},
		{"decision", false, true, true},
		{"decision", true, true, true},
		{"people", true, true, false},
		{"", true, true, false},
	} {
		if got := allowedDecisionAdministrationTarget(tc.target, tc.organisation, tc.decision); got != tc.want {
			t.Fatalf("target=%q organisation=%v decision=%v: got %v want %v", tc.target, tc.organisation, tc.decision, got, tc.want)
		}
	}
}
