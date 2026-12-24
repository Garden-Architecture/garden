package main

import "testing"

func TestAuthorityHistoryDecisionConnectionRequiresExplicitAdministration(t *testing.T) {
	for _, tc := range []struct {
		target       string
		organisation bool
		decision     bool
		want         bool
	}{
		{"product", false, false, true},
		{"organisation", false, true, false},
		{"organisation", true, false, true},
		{"decision", false, false, false},
		{"decision", true, false, false},
		{"decision", false, true, true},
		{"decision", true, true, true},
		{"people", true, true, false},
	} {
		if got := authorityHistoryConnectionTargetAllowed(tc.target, tc.organisation, tc.decision); got != tc.want {
			t.Fatalf("target=%q organisation=%v decision=%v: got %v want %v", tc.target, tc.organisation, tc.decision, got, tc.want)
		}
	}
}

func TestAuthorityHistoryParticipantManagerRemainsProductOrOrganisation(t *testing.T) {
	for _, tc := range []struct {
		target       string
		organisation bool
		want         bool
	}{
		{"product", false, true},
		{"organisation", false, false},
		{"organisation", true, true},
		{"decision", true, false},
		{"decision", false, false},
		{"people", true, false},
	} {
		if got := authorityHistoryManagerTargetAllowed(tc.target, tc.organisation); got != tc.want {
			t.Fatalf("target=%q organisation=%v: got %v want %v", tc.target, tc.organisation, got, tc.want)
		}
	}
}
