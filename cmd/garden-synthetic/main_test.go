package main

import (
	"slices"
	"strings"
	"testing"
)

func TestParseVerificationScope(t *testing.T) {
	for _, test := range []struct {
		raw  string
		want string
	}{
		{raw: "", want: verificationScopeFull},
		{raw: "full", want: verificationScopeFull},
		{raw: "container-demonstration", want: verificationScopeContainer},
	} {
		got, err := parseVerificationScope(test.raw)
		if err != nil || got != test.want {
			t.Fatalf("parseVerificationScope(%q) = (%q, %v), want %q", test.raw, got, err, test.want)
		}
	}
	if _, err := parseVerificationScope("partial"); err == nil {
		t.Fatal("parseVerificationScope accepted an unknown scope")
	}
}

func TestExplicitSourceIdentity(t *testing.T) {
	for _, test := range []struct {
		name     string
		revision string
		status   string
		modified bool
	}{
		{name: "sha1 clean", revision: strings.Repeat("a", 40), status: "false", modified: false},
		{name: "sha256 modified", revision: strings.Repeat("b", 64), status: "true", modified: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("GARDEN_SOURCE_REVISION", test.revision)
			t.Setenv("GARDEN_SOURCE_MODIFIED", test.status)
			revision, modified, err := explicitSourceIdentity()
			if err != nil {
				t.Fatalf("explicitSourceIdentity: %v", err)
			}
			if revision != test.revision || modified != test.modified {
				t.Fatalf("got (%q, %t), want (%q, %t)", revision, modified, test.revision, test.modified)
			}
		})
	}
}

func TestExplicitSourceIdentityRejectsInvalidProvenance(t *testing.T) {
	for _, test := range []struct {
		name     string
		revision string
		status   string
	}{
		{name: "missing revision", revision: "", status: "false"},
		{name: "missing status", revision: strings.Repeat("a", 40), status: ""},
		{name: "short revision", revision: strings.Repeat("a", 39), status: "false"},
		{name: "non-hex revision", revision: strings.Repeat("g", 40), status: "false"},
		{name: "null revision", revision: strings.Repeat("0", 40), status: "false"},
		{name: "invalid status", revision: strings.Repeat("a", 40), status: "yes"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("GARDEN_SOURCE_REVISION", test.revision)
			t.Setenv("GARDEN_SOURCE_MODIFIED", test.status)
			if _, _, err := explicitSourceIdentity(); err == nil {
				t.Fatal("explicitSourceIdentity accepted invalid provenance")
			}
		})
	}
}

func TestContainerScopeRequiresExplicitProvenance(t *testing.T) {
	t.Setenv("GARDEN_SOURCE_REVISION", "")
	t.Setenv("GARDEN_SOURCE_MODIFIED", "")
	if _, _, err := sourceIdentity(verificationScopeContainer); err == nil {
		t.Fatal("container scope fell back to repository discovery")
	}
}

func TestVerificationChecksByScope(t *testing.T) {
	full := verificationChecks(verificationScopeFull)
	if !slices.Contains(full, "independent-database-restore") || len(full) != 13 {
		t.Fatalf("unexpected full checks: %v", full)
	}
	container := verificationChecks(verificationScopeContainer)
	if slices.Contains(container, "independent-database-restore") || len(container) != 12 {
		t.Fatalf("unexpected container checks: %v", container)
	}
	if !slices.Contains(container, "history-after-restart") || !slices.Contains(container, "projection-rebuild") || !slices.Contains(container, "connection-revoked") {
		t.Fatalf("container checks dropped non-recovery coverage: %v", container)
	}
}

func TestVerificationCommandByScope(t *testing.T) {
	if got := verificationCommand(verificationScopeFull); got != "scripts/synthetic-garden.sh" {
		t.Fatalf("unexpected full command: %q", got)
	}
	wantContainer := "docker compose -f deploy/compose.synthetic.yml up --build --exit-code-from demonstration"
	if got := verificationCommand(verificationScopeContainer); got != wantContainer {
		t.Fatalf("unexpected container command: %q", got)
	}
}
