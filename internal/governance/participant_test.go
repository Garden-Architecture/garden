package governance

import (
	"context"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/store"
)

func TestValidParticipantID(t *testing.T) {
	for _, valid := range []string{"person:alice", "software:agent-1", "participant:fixture", "service:garden-worker", "owner:one"} {
		if !validParticipantID(valid) {
			t.Errorf("valid participant ID rejected: %q", valid)
		}
	}
	for _, invalid := range []string{"", "person:", ":alice", "plain", "person:alice smith", "person:alice*", "grant:one", "credential:one", "connection:one", "binding:one", " person:alice", strings.Repeat("person:", 30)} {
		if validParticipantID(invalid) {
			t.Errorf("invalid participant ID accepted: %q", invalid)
		}
	}
}

func TestManageParticipantRejectsInvalidInputBeforeAuthority(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	var nilStore *store.PostgresStore
	valid := Participant{ID: "software:new", Title: "New participant"}
	for _, tc := range []struct {
		name                            string
		people                          *store.PostgresStore
		tenant, manager, target, action string
		participant                     Participant
		clock                           func() time.Time
	}{
		{"nil store", nilStore, "tenant", "grant:manager", "product", "create", valid, clock},
		{"nil clock", nilStore, "tenant", "grant:manager", "product", "create", valid, nil},
		{"empty tenant", nilStore, "", "grant:manager", "product", "create", valid, clock},
		{"empty manager", nilStore, "tenant", "", "product", "create", valid, clock},
		{"empty target", nilStore, "tenant", "grant:manager", "", "create", valid, clock},
		{"invalid action", nilStore, "tenant", "grant:manager", "product", "amend", valid, clock},
		{"invalid id", nilStore, "tenant", "grant:manager", "product", "create", Participant{ID: "grant:one"}, clock},
		{"invalid title", nilStore, "tenant", "grant:manager", "product", "create", Participant{ID: "software:new", Title: " leading"}, clock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ManageParticipant(context.Background(), tc.people, tc.tenant, tc.manager, tc.target, tc.action, tc.participant, tc.clock); err == nil {
				t.Fatal("invalid participant management accepted")
			}
		})
	}
	if _, err := ManageParticipant(context.Background(), nilStore, "tenant", "grant:manager", "product", "create", valid, clock); err == nil {
		t.Fatal("missing store accepted")
	}
}
