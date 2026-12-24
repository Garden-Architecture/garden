package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/store"
)

func TestGovernedParticipantNodeLifecycle(t *testing.T) {
	_, peopleDSN := database(t)
	people, err := store.NewPostgresStore(peopleDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer people.Close()

	ctx := context.Background()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	tenant, target := "tenant.participants", "product"
	owner, verified := seedIdentityOwner(t, people, tenant, target, now)
	manager := seedManagerGrant(t, people, verified, owner.Participant, tenant, target, now)

	ownerCredential := governance.Credential{ID: "credential:genesis-owner", Subject: owner.Subject, Participant: owner.Participant, Issuer: "issuer", Audience: "garden", AllowedScopes: []string{"ledger.read:product"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	if _, err = governance.ManageCredential(verified, people, tenant, manager, target, "issue", ownerCredential, clock); err != nil {
		t.Fatal(err)
	}
	ownerPrincipal := auth.Principal{CredentialID: ownerCredential.ID, Subject: ownerCredential.Subject, Participant: ownerCredential.Participant, Tenant: tenant, Issuer: ownerCredential.Issuer, Audience: ownerCredential.Audience, Scopes: ownerCredential.AllowedScopes, IssuedAt: now.Add(-10 * time.Second).Unix(), ExpiresAt: now.Add(2 * time.Minute).Unix()}
	if err = governance.CheckCredential(ctx, people, ownerPrincipal, target, now); err != nil {
		t.Fatalf("genesis owner credential denied: %v", err)
	}
	wrongKindCredential := governance.Credential{ID: "credential:non-participant", Subject: "non-participant", Participant: manager, Issuer: "issuer", Audience: "garden", AllowedScopes: []string{"ledger.read:product"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	if _, err = governance.ManageCredential(verified, people, tenant, manager, target, "issue", wrongKindCredential, clock); err != nil {
		t.Fatal(err)
	}
	wrongKindPrincipal := auth.Principal{CredentialID: wrongKindCredential.ID, Subject: wrongKindCredential.Subject, Participant: wrongKindCredential.Participant, Tenant: tenant, Issuer: wrongKindCredential.Issuer, Audience: wrongKindCredential.Audience, Scopes: wrongKindCredential.AllowedScopes, IssuedAt: now.Add(-10 * time.Second).Unix(), ExpiresAt: now.Add(2 * time.Minute).Unix()}
	if err = governance.CheckCredential(ctx, people, wrongKindPrincipal, target, now); err == nil {
		t.Fatal("credential for non-participant node accepted")
	}

	participant := governance.Participant{ID: "software:new-participant", Title: "New participant"}
	created, err := governance.ManageParticipant(verified, people, tenant, manager, target, "create", participant, clock)
	if err != nil || created == nil || created.ActorID != owner.Participant || len(created.Changes) != 1 || created.Changes[0].Kind != domain.ChangeCreateNode {
		t.Fatalf("participant creation failed: %+v %v", created, err)
	}
	originalPosition, err := people.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	active := readParticipantLifecycleNode(t, people, participant.ID, originalPosition)
	if active.Title != participant.Title || active.Meta["kind"] != "participant" || active.Meta["tenant"] != tenant || active.Meta["status"] != "active" || active.Meta["granting_authority"] != manager || active.Meta["recorded_by"] != owner.Participant {
		t.Fatalf("unexpected created participant: %+v", active)
	}
	if _, err = governance.ManageParticipant(verified, people, tenant, manager, target, "create", participant, clock); err == nil {
		t.Fatal("duplicate participant creation accepted")
	}
	if _, err = governance.ManageParticipant(verified, people, tenant, "grant:missing", target, "revoke", governance.Participant{ID: participant.ID}, clock); err == nil {
		t.Fatal("participant revocation accepted without manager authority")
	}

	binding := governance.IdentityBinding{ID: "binding:new-participant", Issuer: "https://idp.participant.example", Subject: "new-participant", Participant: participant.ID, AllowedScopes: []string{"ledger.read:product"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, err = governance.ManageIdentityBinding(verified, people, tenant, manager, target, "issue", binding, clock); err != nil {
		t.Fatalf("identity binding for created participant failed: %v", err)
	}
	connection := governance.Connection{ID: "connection:new-participant", Participant: participant.ID, TargetLedger: target, Purpose: "development", Actions: []string{"read"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, err = governance.ManageConnection(verified, people, tenant, manager, "issue", connection, clock); err != nil {
		t.Fatalf("connection for created participant failed: %v", err)
	}
	external := auth.Principal{CredentialID: binding.ID, Subject: binding.Subject, Participant: participant.ID, Tenant: tenant, Issuer: binding.Issuer, Audience: "garden-api", Scopes: binding.AllowedScopes, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	if err = governance.CheckCredential(ctx, people, external, target, now); err != nil {
		t.Fatalf("active participant credential denied: %v", err)
	}
	if _, err = governance.CheckConnection(ctx, people, external, connection.ID, target, connection.Purpose, "read", now); err != nil {
		t.Fatalf("active participant connection denied: %v", err)
	}

	revoked, err := governance.ManageParticipant(verified, people, tenant, manager, target, "revoke", governance.Participant{ID: participant.ID}, clock)
	if err != nil || revoked == nil || len(revoked.Changes) != 1 || revoked.Changes[0].Kind != domain.ChangeAmendNode {
		t.Fatalf("participant revocation failed: %+v %v", revoked, err)
	}
	revokedPosition, err := people.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	inactive := readParticipantLifecycleNode(t, people, participant.ID, revokedPosition)
	if inactive.Meta["status"] != "revoked" || inactive.Meta["revoked_at"] != now.Format(time.RFC3339Nano) || inactive.Meta["revoked_by"] != owner.Participant || inactive.Meta["management_authority"] != manager || inactive.Meta["granting_authority"] != manager {
		t.Fatalf("unexpected revoked participant: %+v", inactive)
	}
	historical := readParticipantLifecycleNode(t, people, participant.ID, originalPosition)
	if historical.Meta["status"] != "active" {
		t.Fatalf("participant history was rewritten: %+v", historical)
	}
	if _, err = governance.ManageParticipant(verified, people, tenant, manager, target, "revoke", governance.Participant{ID: participant.ID}, clock); err == nil {
		t.Fatal("second participant revocation accepted")
	}
	if _, err = governance.ManageParticipant(verified, people, tenant, manager, target, "create", participant, clock); err == nil {
		t.Fatal("revoked participant was recreated")
	}
	if err = governance.CheckCredential(ctx, people, external, target, now); err == nil {
		t.Fatal("revoked participant credential remained valid")
	}
	if _, err = governance.ResolveIdentityBinding(ctx, people, tenant, binding.Issuer, binding.Subject, target, now); !errors.Is(err, auth.ErrIdentityBindingDenied) {
		t.Fatalf("revoked participant identity binding was not denied: %v", err)
	}
	if _, err = governance.CheckConnection(ctx, people, external, connection.ID, target, connection.Purpose, "read", now); !errors.Is(err, governance.ErrConnectionDenied) {
		t.Fatalf("revoked participant connection was not denied: %v", err)
	}
	secondBinding := binding
	secondBinding.ID = "binding:new-participant-two"
	secondBinding.Subject = "new-participant-two"
	if _, err = governance.ManageIdentityBinding(verified, people, tenant, manager, target, "issue", secondBinding, clock); err == nil {
		t.Fatal("identity binding issued for revoked participant")
	}

	legacyParticipant := governance.Participant{ID: "software:legacy-participant", Title: "Legacy participant"}
	if _, err = governance.ManageParticipant(verified, people, tenant, manager, target, "create", legacyParticipant, clock); err != nil {
		t.Fatal(err)
	}
	credential := governance.Credential{ID: "credential:legacy-participant", Subject: "software:legacy-subject", Participant: legacyParticipant.ID, Issuer: "issuer", Audience: "garden", AllowedScopes: []string{"ledger.read:product"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	if _, err = governance.ManageCredential(verified, people, tenant, manager, target, "issue", credential, clock); err != nil {
		t.Fatal(err)
	}
	legacy := auth.Principal{CredentialID: credential.ID, Subject: credential.Subject, Participant: credential.Participant, Tenant: tenant, Issuer: credential.Issuer, Audience: credential.Audience, Scopes: credential.AllowedScopes, IssuedAt: now.Add(-10 * time.Second).Unix(), ExpiresAt: now.Add(2 * time.Minute).Unix()}
	if err = governance.CheckCredential(ctx, people, legacy, target, now); err != nil {
		t.Fatalf("active legacy participant credential denied: %v", err)
	}
	if _, err = governance.ManageParticipant(verified, people, tenant, manager, target, "revoke", governance.Participant{ID: legacyParticipant.ID}, clock); err != nil {
		t.Fatal(err)
	}
	if err = governance.CheckCredential(ctx, people, legacy, target, now); err == nil {
		t.Fatal("legacy credential survived participant revocation")
	}

	scopedParticipant := governance.Participant{ID: "software:manager-scope"}
	if _, err = governance.ManageParticipant(verified, people, tenant, manager, target, "create", scopedParticipant, clock); err != nil {
		t.Fatal(err)
	}
	if _, err = governance.ManageGrant(verified, people, tenant, manager, "revoke", governance.Grant{ID: manager, TargetLedger: target}, clock); err != nil {
		t.Fatal(err)
	}
	if _, err = governance.ManageParticipant(verified, people, tenant, manager, target, "revoke", scopedParticipant, clock); err == nil {
		t.Fatal("participant changed after manager revocation")
	}
}

func readParticipantLifecycleNode(t *testing.T, people *store.PostgresStore, id string, position int64) *domain.Node {
	t.Helper()
	tx, err := people.OpenTx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	node, err := tx.GetNode(context.Background(), id, position)
	if err != nil {
		t.Fatalf("participant node %s unavailable at %d: %v", id, position, err)
	}
	return node
}
