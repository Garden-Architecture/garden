package governance

import (
	"context"
	"testing"

	"garden.local/architecture/internal/store"
)

func TestProvenanceVerificationFailsClosedWithoutAvailableAuthority(t *testing.T) {
	ctx := context.Background()
	empty := &store.PostgresStore{}
	if err := VerifyPeopleGenesis(ctx, nil, "tenant", "person:owner"); err == nil {
		t.Fatal("People genesis accepted without store")
	}
	if err := VerifyPeopleGenesis(ctx, empty, "tenant", "person:owner"); err == nil {
		t.Fatal("People genesis accepted without connection")
	}
	if err := VerifyPeopleGenesis(ctx, empty, "", "person:owner"); err == nil {
		t.Fatal("People genesis accepted without tenant")
	}
	if err := VerifyParticipantProvenance(ctx, nil, "tenant", "person:one"); err == nil {
		t.Fatal("participant provenance accepted without store")
	}
	if err := VerifyParticipantProvenance(ctx, empty, "", "person:one"); err == nil {
		t.Fatal("participant provenance accepted without tenant")
	}
	if err := VerifyGrantProvenance(ctx, nil, "grant:one", "person:one", "approve", "product"); err == nil {
		t.Fatal("grant provenance accepted without store")
	}
	if err := VerifyGrantProvenance(ctx, empty, "grant:one", "", "approve", "product"); err == nil {
		t.Fatal("grant provenance accepted without subject")
	}
}
