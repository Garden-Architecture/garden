// garden-first provisions an explicitly synthetic candidate in a fresh database.
// It is not suitable for real Product context or protected key custody.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/gardengate"
	"garden.local/architecture/internal/genesis"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
	_ "github.com/lib/pq"
)

const tenant = "first.synthetic"
const owner = "person:synthetic-owner"
const participant = "software:synthetic-participant"
const issuer = "first-synthetic-issuer"
const audience = "garden-first-synthetic"

func run() error {
	raw := os.Getenv("GARDEN_FIRST_DSN")
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "postgres" || u.Hostname() != "127.0.0.1" || u.Path != "/garden_first_fixture" || u.User == nil || u.User.Username() != "garden_first_admin" || u.Query().Get("search_path") != "" {
		return fmt.Errorf("refusing non-synthetic first-Garden database")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	state := filepath.Join(cwd, ".garden-first")
	if len(os.Args) != 2 || (os.Args[1] != "provision" && os.Args[1] != "renew") {
		return fmt.Errorf("expected synthetic provision or renew")
	}
	db, err := sql.Open("postgres", raw)
	if err != nil {
		return err
	}
	defer db.Close()
	if err = db.Ping(); err != nil {
		return fmt.Errorf("synthetic database unavailable")
	}
	if os.Args[1] == "renew" {
		return renew(ctxDSN(u, "first_people"), state)
	}
	schemas := []string{"first_people", "first_decision", "first_product"}
	var count int
	if err = db.QueryRow(`SELECT count(*) FROM pg_namespace WHERE nspname IN ('first_people','first_decision','first_product')`).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return fmt.Errorf("candidate schemas already exist; refusing to overwrite")
	}
	dsn := func(schema string) string {
		copy := *u
		q := copy.Query()
		q.Set("search_path", schema)
		copy.RawQuery = q.Encode()
		return copy.String()
	}
	files, err := filepath.Glob("migrations/*.sql")
	if err != nil || len(files) == 0 {
		return fmt.Errorf("migrations unavailable")
	}
	for _, schema := range schemas {
		if _, err = db.Exec(`CREATE SCHEMA ` + schema); err != nil {
			return err
		}
		connection, err := sql.Open("postgres", dsn(schema))
		if err != nil {
			return err
		}
		for _, path := range files {
			body, e := os.ReadFile(path)
			if e != nil {
				connection.Close()
				return e
			}
			if _, e = connection.Exec(string(body)); e != nil {
				connection.Close()
				return fmt.Errorf("migration %s: %w", filepath.Base(path), e)
			}
		}
		connection.Close()
	}
	open := func(schema string) (*store.PostgresStore, error) { return store.NewPostgresStore(dsn(schema)) }
	people, err := open(schemas[0])
	if err != nil {
		return err
	}
	defer people.Close()
	decisions, err := open(schemas[1])
	if err != nil {
		return err
	}
	defer decisions.Close()
	product, err := open(schemas[2])
	if err != nil {
		return err
	}
	defer product.Close()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	writeNew := func(name, value string) error {
		f, e := os.OpenFile(filepath.Join(state, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		defer f.Close()
		_, e = f.WriteString(value + "\n")
		return e
	}
	if err = writeNew("issuer-private", base64.StdEncoding.EncodeToString(private)); err != nil {
		return err
	}
	if err = writeNew("issuer-public", base64.StdEncoding.EncodeToString(pub)); err != nil {
		return err
	}
	now := time.Now().UTC()
	ownerPrincipal := auth.Principal{Subject: "synthetic:owner-service", Participant: owner, Tenant: tenant, Issuer: issuer, Audience: audience, Scopes: []string{"garden.genesis", "people.grant", "decision.approve", "ledger.apply"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix()}
	token, err := auth.SignEd25519(ownerPrincipal, private)
	if err != nil {
		return err
	}
	ctx, err := (auth.Verifier{PublicKey: pub, Issuer: issuer, Audience: audience, Now: time.Now}).Authenticate(context.Background(), token, "garden.genesis")
	if err != nil {
		return err
	}
	if err = ledgeridentity.BindNew(ctx, product, ledgeridentity.Identity{Tenant: tenant, Ledger: "product", Validator: productledger.ValidatorID}, now); err != nil {
		return err
	}
	if _, err = genesis.Establish(ctx, people, genesis.Spec{TenantID: tenant, LedgerID: "people", OwnerID: owner, AuthorityUntil: now.Add(time.Hour)}, time.Now); err != nil {
		return err
	}
	for _, grant := range []governance.Grant{
		{ID: "grant:synthetic-manager", Subject: owner, Permission: "manage", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(29 * 24 * time.Hour)},
		{ID: "grant:synthetic-approve", Subject: owner, Permission: "approve", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(45 * time.Minute)},
		{ID: "grant:synthetic-execute", Subject: owner, Permission: "execute", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(45 * time.Minute)},
		{ID: "grant:synthetic-routine", Subject: participant, Permission: "routine", TargetLedger: "product", TargetResource: "product:synthetic", AllowedResources: []string{"job:synthetic"}, AllowedIncrements: []string{"F1"}, PolicyVersion: productledger.RoutinePolicyVersion, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(45 * time.Minute)},
	} {
		if _, err = governance.CreateGrant(ctx, people, tenant, grant, time.Now); err != nil {
			return err
		}
	}
	credential := governance.Credential{ID: "credential:synthetic", Subject: "service:synthetic", Participant: participant, Issuer: issuer, Audience: audience, AllowedScopes: []string{"ledger.plan", "ledger.apply", "ledger.read:product"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(40 * time.Minute)}
	if _, err = governance.ManageCredential(ctx, people, tenant, "grant:synthetic-manager", "product", "issue", credential, time.Now); err != nil {
		return err
	}
	software := auth.Principal{CredentialID: credential.ID, Subject: credential.Subject, Participant: participant, Tenant: tenant, Issuer: issuer, Audience: audience, Scopes: credential.AllowedScopes, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(30 * time.Minute).Unix()}
	softwareToken, err := auth.SignEd25519(software, private)
	if err != nil {
		return err
	}
	if err = writeNew("participant-token", softwareToken); err != nil {
		return err
	}
	sources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: "product", Now: time.Now}
	gate := gardengate.PrincipalGate{Tenant: tenant, Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: time.Now}}
	svc := kernel.NewServiceWithValidators(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize, map[string]kernel.ValidateEffect{productledger.ValidatorID: productledger.ValidateEffect})
	node := func(id, title, kind string, data map[string]interface{}) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": kind, "data": data}}}
	}
	link := func(id, from, to string) domain.Intent {
		return domain.Intent{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": id, "from_node_id": from, "to_node_id": to, "type": "contains"}}
	}
	intents := []domain.Intent{
		node("product:synthetic", "Synthetic Product", "product", map[string]interface{}{"description": "Synthetic verification context", "purpose": "Exercise the separate candidate"}),
		node("goal:synthetic", "Synthetic outcome", "goal", map[string]interface{}{"outcome": "A testable local candidate"}),
		node("job:synthetic", "Synthetic work", "job", map[string]interface{}{"jobToBeDone": "When testing, verify governed participation"}),
		node("work:synthetic", "Synthetic Work Item", "work-item", map[string]interface{}{"description": "Verify the candidate", "snapshotMetadata": map[string]interface{}{"increment": "F1", "status": "planned"}}),
		link("link:synthetic-pg", "product:synthetic", "goal:synthetic"), link("link:synthetic-gj", "goal:synthetic", "job:synthetic"), link("link:synthetic-jw", "job:synthetic", "work:synthetic"),
	}
	plan, err := svc.Plan(ctx, kernel.PlanRequest{ActorID: owner, Intents: intents})
	if err != nil {
		return err
	}
	if _, err = governance.Approve(ctx, people, decisions, tenant, "grant:synthetic-approve", "product", "decision:synthetic-seed", plan.ID, plan.Hash, owner, "grant:synthetic-execute", now.Add(10*time.Minute), time.Now); err != nil {
		return err
	}
	if _, err = svc.Apply(ctx, kernel.ApplyRequest{ActorID: owner, PlanID: plan.ID, PlanHash: plan.Hash, ResolutionID: "decision:synthetic-seed"}); err != nil {
		return err
	}
	if strings.TrimSpace(softwareToken) == "" {
		return fmt.Errorf("credential unavailable")
	}
	fmt.Println("Separate synthetic Product, People and Decision context provisioned; not approved for real data.")
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "first-Garden candidate:", err)
		os.Exit(1)
	}
}

func ctxDSN(u *url.URL, schema string) string {
	copy := *u
	q := copy.Query()
	q.Set("search_path", schema)
	copy.RawQuery = q.Encode()
	return copy.String()
}

// renew is a privileged synthetic maintenance operation. Its same-account
// issuer key is not an operational security boundary.
func renew(peopleDSN, state string) error {
	encoded, err := os.ReadFile(filepath.Join(state, "issuer-private"))
	if err != nil {
		return fmt.Errorf("synthetic issuer unavailable")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid synthetic issuer")
	}
	private := ed25519.PrivateKey(raw)
	public := private.Public().(ed25519.PublicKey)
	oldBytes, err := os.ReadFile(filepath.Join(state, "participant-token"))
	if err != nil {
		return fmt.Errorf("prior synthetic credential unavailable")
	}
	pieces := strings.Split(strings.TrimSpace(string(oldBytes)), ".")
	if len(pieces) != 2 {
		return fmt.Errorf("invalid prior synthetic credential")
	}
	signature, err := base64.RawURLEncoding.DecodeString(pieces[1])
	if err != nil || !ed25519.Verify(public, []byte(pieces[0]), signature) {
		return fmt.Errorf("invalid prior synthetic signature")
	}
	body, err := base64.RawURLEncoding.DecodeString(pieces[0])
	if err != nil {
		return err
	}
	var prior auth.Principal
	if err = json.Unmarshal(body, &prior); err != nil {
		return err
	}
	if prior.Tenant != tenant || prior.Participant != participant || prior.Issuer != issuer || prior.Audience != audience || !strings.HasPrefix(prior.CredentialID, "credential:synthetic") {
		return fmt.Errorf("prior credential outside synthetic scope")
	}
	people, err := store.NewPostgresStore(peopleDSN)
	if err != nil {
		return err
	}
	defer people.Close()
	now := time.Now().UTC()
	p := auth.Principal{Subject: "synthetic:owner-service", Participant: owner, Tenant: tenant, Issuer: issuer, Audience: audience, Scopes: []string{"people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix()}
	ownerToken, err := auth.SignEd25519(p, private)
	if err != nil {
		return err
	}
	ctx, err := (auth.Verifier{PublicKey: public, Issuer: issuer, Audience: audience, Now: time.Now}).Authenticate(context.Background(), ownerToken, "people.grant")
	if err != nil {
		return err
	}
	manager := governance.Grant{ID: "grant:synthetic-manager", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(29 * 24 * time.Hour)}
	if _, err = governance.ManageGrant(ctx, people, tenant, manager.ID, "amend", manager, time.Now); err != nil {
		return fmt.Errorf("manager renewal denied: %w", err)
	}
	standing := governance.Grant{ID: "grant:synthetic-routine", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(24 * time.Hour)}
	if _, err = governance.ManageGrant(ctx, people, tenant, manager.ID, "amend", standing, time.Now); err != nil {
		return fmt.Errorf("standing renewal denied: %w", err)
	}
	random := make([]byte, 12)
	if _, err = rand.Read(random); err != nil {
		return err
	}
	suffix := hex.EncodeToString(random)
	credential := governance.Credential{ID: "credential:synthetic-" + suffix, Subject: "service:synthetic", Participant: participant, Issuer: issuer, Audience: audience, AllowedScopes: []string{"ledger.plan", "ledger.apply", "ledger.read:product"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(24 * time.Hour)}
	if _, err = governance.ManageCredential(ctx, people, tenant, manager.ID, "product", "issue", credential, time.Now); err != nil {
		return err
	}
	next := auth.Principal{CredentialID: credential.ID, Subject: credential.Subject, Participant: participant, Tenant: tenant, Issuer: issuer, Audience: audience, Scopes: credential.AllowedScopes, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	token, err := auth.SignEd25519(next, private)
	if err != nil {
		return err
	}
	// Preserve the previous token before atomically switching the synthetic client.
	path := filepath.Join(state, "participant-token")
	archived := filepath.Join(state, "participant-token-previous-"+suffix)
	if err = os.Link(path, archived); err != nil {
		return fmt.Errorf("preserve prior credential: %w", err)
	}
	temp := filepath.Join(state, "participant-token-next-"+suffix)
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.WriteString(token + "\n"); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(temp, path); err != nil {
		return err
	}
	if _, err = governance.ManageCredential(ctx, people, tenant, manager.ID, "product", "revoke", governance.Credential{ID: prior.CredentialID}, time.Now); err != nil {
		return fmt.Errorf("new credential installed but prior revocation unresolved: %w", err)
	}
	fmt.Println("Synthetic manager and participant credential renewed; prior credential revoked.")
	return nil
}
