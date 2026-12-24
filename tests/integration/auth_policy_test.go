package integration

import (
	"context"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/store"
)

func TestGovernedAuthenticationPolicyHistory(t *testing.T) {
	_, dsn := database(t)
	people, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer people.Close()
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	tenant, target, issuer := "tenant.policy", "product", "https://issuer.example"
	owner, verified := seedIdentityOwner(t, people, tenant, target, now)
	manager := seedManagerGrant(t, people, verified, owner.Participant, tenant, target, now)
	id := "policy:synthetic-v1"
	p := auth.AlgorithmPolicy{Version: id, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Hour), TokenAlgorithms: []string{"ML-DSA-65"}}
	issued, err := governance.ManageAuthenticationPolicy(verified, people, tenant, manager, target, "issue", id, issuer, p, clock)
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(at time.Time) (auth.AlgorithmPolicy, error) {
		return governance.ResolveAuthenticationPolicy(context.Background(), people, tenant, target, issuer, id, at)
	}
	selected, err := resolve(now)
	if err != nil || selected.CheckTokenAlgorithm("ML-DSA-65", now) != nil {
		t.Fatalf("governed policy unavailable: %v", err)
	}
	if selected.CheckTokenAlgorithm("ES256", now) == nil {
		t.Fatal("unauthorised downgrade accepted")
	}
	if _, err = resolve(p.EffectiveUntil); err == nil {
		t.Fatal("expired policy accepted")
	}
	if _, err = governance.ResolveAuthenticationPolicy(context.Background(), people, tenant, target, "https://other.example", id, now); err == nil {
		t.Fatal("issuer substitution accepted")
	}
	if _, err = people.DB().ExecContext(context.Background(), `UPDATE nodes SET meta_json=jsonb_set(meta_json,'{token_algorithms}','["ES256"]'::jsonb) WHERE node_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err = resolve(now); err == nil {
		t.Fatal("inconsistent policy projection accepted")
	}
	if err = people.RebuildGraphProjections(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err = resolve(now); err != nil {
		t.Fatalf("policy unavailable after rebuild: %v", err)
	}
	if _, err = governance.ManageAuthenticationPolicy(verified, people, tenant, manager, target, "revoke", id, issuer, auth.AlgorithmPolicy{}, clock); err != nil {
		t.Fatal(err)
	}
	if _, err = resolve(now); err == nil {
		t.Fatal("revoked policy accepted")
	}
	tx, err := people.OpenTx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	historical, err := tx.GetNode(context.Background(), id, issued.Seq)
	_ = tx.Rollback()
	if err != nil || historical.Meta["status"] != "active" {
		t.Fatal("historical policy version was not retained")
	}
	if err = people.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = resolve(now); err == nil {
		t.Fatal("unavailable policy source accepted")
	}
}

func TestGovernedAuthenticationPolicySupportsIssuerEd25519Tokens(t *testing.T) {
	_, dsn := database(t)
	people, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer people.Close()
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	tenant, target, issuer := "tenant.issuer-ed25519", "product", "local-issuer"
	owner, verified := seedIdentityOwner(t, people, tenant, target, now)
	manager := seedManagerGrant(t, people, verified, owner.Participant, tenant, target, now)
	id := "policy:issuer-ed25519-v1"
	p := auth.AlgorithmPolicy{Version: id, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Hour), TokenAlgorithms: []string{"Ed25519"}}
	if _, err = governance.ManageAuthenticationPolicy(verified, people, tenant, manager, target, "issue", id, issuer, p, clock); err != nil {
		t.Fatalf("issuer Ed25519 token policy rejected: %v", err)
	}
	selected, err := governance.ResolveAuthenticationPolicy(context.Background(), people, tenant, target, issuer, id, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = selected.CheckTokenAlgorithm("Ed25519", now); err != nil {
		t.Fatalf("issuer Ed25519 token policy unavailable: %v", err)
	}
	if err = selected.CheckTokenAlgorithm("ML-DSA-65", now); err == nil {
		t.Fatal("unlisted token algorithm accepted")
	}
	unsupported := p
	unsupported.Version = "policy:unsupported-token-v1"
	unsupported.TokenAlgorithms = []string{"RS256"}
	if _, err = governance.ManageAuthenticationPolicy(verified, people, tenant, manager, target, "issue", unsupported.Version, issuer, unsupported, clock); err == nil {
		t.Fatal("unsupported token algorithm accepted")
	}
}
