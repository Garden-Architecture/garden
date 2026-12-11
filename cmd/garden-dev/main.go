// garden-dev provides an explicitly synthetic, persistent local development fixture.
// It refuses non-loopback, non-development database identities.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/genesis"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/store"
	"github.com/google/uuid"
	_ "github.com/lib/pq"
)

const tenant = "development.test"
const owner = "development:owner"
const manager = "development:manager"

func token(p auth.Principal, key []byte) (string, error) {
	b, e := json.Marshal(p)
	if e != nil {
		return "", e
	}
	body := base64.RawURLEncoding.EncodeToString(b)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "development Garden:", e)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("expected provision, interact, recheck, renew or inspect")
	}
	action := os.Args[1]
	if action != "provision" && action != "interact" && action != "inspect" && action != "recheck" && action != "renew" {
		return fmt.Errorf("unsupported action")
	}
	raw := os.Getenv("GARDEN_DEV_DSN")
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "postgres" || u.Hostname() != "127.0.0.1" || u.Path != "/garden_dev" || u.User == nil || u.User.Username() != "garden_dev" || u.Query().Get("search_path") != "" {
		return fmt.Errorf("refusing non-development database")
	}
	key, e := base64.StdEncoding.DecodeString(os.Getenv("GARDEN_DEV_KEY"))
	if e != nil || len(key) < 32 {
		return fmt.Errorf("development signing key unavailable")
	}
	admin, e := sql.Open("postgres", raw)
	if e != nil {
		return e
	}
	defer admin.Close()
	if e = admin.Ping(); e != nil {
		return fmt.Errorf("development database unavailable")
	}
	schemaDSN := func(schema string) string {
		v := *u
		q := v.Query()
		q.Set("search_path", schema)
		v.RawQuery = q.Encode()
		return v.String()
	}
	schemas := []string{"garden_people", "garden_decision", "garden_target", "garden_runtime"}
	if action == "provision" {
		var count int
		if e = admin.QueryRow(`SELECT count(*) FROM pg_namespace WHERE nspname IN ('garden_people','garden_decision','garden_target','garden_runtime')`).Scan(&count); e != nil {
			return e
		}
		if count != 0 {
			return fmt.Errorf("development schemas already exist; refusing to overwrite")
		}
		files, e := filepath.Glob("migrations/*.sql")
		if e != nil || len(files) == 0 {
			return fmt.Errorf("migrations unavailable")
		}
		for _, schema := range schemas {
			if _, e = admin.Exec(`CREATE SCHEMA ` + schema); e != nil {
				return e
			}
			db, e := sql.Open("postgres", schemaDSN(schema))
			if e != nil {
				return e
			}
			for _, path := range files {
				body, e := os.ReadFile(path)
				if e != nil {
					db.Close()
					return e
				}
				if _, e = db.Exec(string(body)); e != nil {
					db.Close()
					return fmt.Errorf("migration failed: %s", filepath.Base(path))
				}
			}
			db.Close()
		}
	}
	open := func(schema string) (*store.PostgresStore, error) { return store.NewPostgresStore(schemaDSN(schema)) }
	people, e := open(schemas[0])
	if e != nil {
		return e
	}
	defer people.Close()
	decisions, e := open(schemas[1])
	if e != nil {
		return e
	}
	defer decisions.Close()
	target, e := open(schemas[2])
	if e != nil {
		return e
	}
	defer target.Close()
	now := time.Now().UTC()
	principal := auth.Principal{Subject: "development-service", Participant: owner, Tenant: tenant, Issuer: "garden-development", Audience: "garden-development", Scopes: []string{"garden.genesis", "people.grant", "decision.approve", "decision.observe", "ledger.plan", "ledger.apply", "ledger.read:target", "ledger.read:people", "ledger.read:decision"}, IssuedAt: now.Add(-time.Second).Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix()}
	credential, e := token(principal, key)
	if e != nil {
		return e
	}
	ctx, e := (auth.Verifier{Key: key, Issuer: principal.Issuer, Audience: principal.Audience, Now: time.Now}).Authenticate(context.Background(), credential, "people.grant")
	if e != nil {
		return e
	}
	if action == "provision" {
		if _, e = genesis.Establish(ctx, people, genesis.Spec{TenantID: tenant, LedgerID: "people", OwnerID: owner, AuthorityUntil: now.Add(time.Hour)}, time.Now); e != nil {
			return fmt.Errorf("genesis: %w", e)
		}
		_, e = governance.CreateGrant(ctx, people, tenant, governance.Grant{ID: manager, Subject: owner, Permission: "manage", TargetLedger: "target", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(29 * 24 * time.Hour)}, time.Now)
		if e != nil {
			return fmt.Errorf("founding management: %w", e)
		}
		fmt.Println("Synthetic development Garden provisioned; existing records were not replaced.")
		return nil
	}
	if action == "inspect" {
		for _, entry := range []struct {
			name string
			st   *store.PostgresStore
		}{{"People", people}, {"Decision", decisions}, {"Target", target}} {
			var count int64
			var content string
			if e = entry.st.DB().QueryRow(`SELECT count(*),COALESCE(string_agg(row_to_json(o)::text,E'\\n' ORDER BY seq),'') FROM operations o`).Scan(&count, &content); e != nil {
				return e
			}
			sum := sha256.Sum256([]byte(content))
			fmt.Printf("%s operations: %d; history SHA-256: %s.\n", entry.name, count, hex.EncodeToString(sum[:]))
		}
		runtime, e := sql.Open("postgres", schemaDSN(schemas[3]))
		if e != nil {
			return e
		}
		defer runtime.Close()
		var exists bool
		if e = runtime.QueryRow(`SELECT to_regclass('runtime_staging') IS NOT NULL`).Scan(&exists); e != nil {
			return e
		}
		if !exists {
			fmt.Println("Runtime Store: no staged writes.")
			return nil
		}
		var count int
		var content string
		if e = runtime.QueryRow(`SELECT count(*),COALESCE(string_agg(row_to_json(s)::text,E'\\n' ORDER BY id),'') FROM runtime_staging s`).Scan(&count, &content); e != nil {
			return e
		}
		sum := sha256.Sum256([]byte(content))
		fmt.Printf("Runtime records: %d; state SHA-256: %s.\n", count, hex.EncodeToString(sum[:]))
		var findingsExist bool
		if e = runtime.QueryRow(`SELECT to_regclass('runtime_findings') IS NOT NULL`).Scan(&findingsExist); e != nil {
			return e
		}
		if findingsExist {
			if e = runtime.QueryRow(`SELECT count(*),COALESCE(string_agg(row_to_json(f)::text,E'\\n' ORDER BY tenant_id,ledger_id,subject_id,rule_id),'') FROM runtime_findings f`).Scan(&count, &content); e != nil {
				return e
			}
			sum = sha256.Sum256([]byte(content))
			fmt.Printf("Derived findings: %d; projection SHA-256: %s.\n", count, hex.EncodeToString(sum[:]))
		}
		return nil
	}
	if action == "renew" {
		_, e = governance.ManageGrant(ctx, people, tenant, manager, "amend", governance.Grant{ID: manager, TargetLedger: "target", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(29 * 24 * time.Hour)}, time.Now)
		if e != nil {
			return fmt.Errorf("management renewal denied; existing data was not reset: %w", e)
		}
		fmt.Println("Development manager grant amended; the previous version remains in history.")
		return nil
	}
	if action == "recheck" {
		var nodeID, planID, approval string
		if e = target.DB().QueryRow(`SELECT c.value->'payload'->>'node_id',o.plan_id FROM operations o CROSS JOIN LATERAL jsonb_array_elements(o.changes_json) c(value) WHERE c.value->>'kind'='CreateNode' ORDER BY o.seq DESC LIMIT 1`).Scan(&nodeID, &planID); e != nil {
			return fmt.Errorf("no target interaction to re-evaluate")
		}
		if e = decisions.DB().QueryRow(`SELECT c.value->'payload'->>'node_id' FROM operations o CROSS JOIN LATERAL jsonb_array_elements(o.changes_json) c(value) WHERE c.value->'payload'->'meta'->>'kind'='plan-approval' AND c.value->'payload'->'meta'->>'plan_id'=$1 ORDER BY o.seq DESC LIMIT 1`, planID).Scan(&approval); e != nil {
			return fmt.Errorf("approval context unavailable")
		}
		var observation string
		if e = decisions.DB().QueryRow(`SELECT c.value->'payload'->>'node_id' FROM operations o CROSS JOIN LATERAL jsonb_array_elements(o.changes_json) c(value) WHERE c.value->'payload'->'meta'->>'kind'='observed-outcome' AND c.value->'payload'->'meta'->>'plan_id'=$1 ORDER BY o.seq DESC LIMIT 1`, planID).Scan(&observation); e != nil && e != sql.ErrNoRows {
			return fmt.Errorf("observation context unavailable")
		}
		worker := exec.Command("node", "components/registry/dist/dev/recheck.js")
		worker.Env = append(os.Environ(), "GARDEN_DEV_TOKEN="+credential, "GARDEN_DEV_NODE="+nodeID, "GARDEN_DEV_APPROVAL="+approval, "GARDEN_DEV_MANAGER="+manager, "GARDEN_DEV_RUNTIME_DSN="+schemaDSN(schemas[3]), "GARDEN_DEV_OBSERVATION="+observation)
		worker.Stdout = os.Stdout
		worker.Stderr = os.Stderr
		if e = worker.Run(); e != nil {
			return fmt.Errorf("context re-evaluation failed")
		}
		return nil
	}
	base := os.Getenv("GARDEN_DEV_API")
	if !strings.HasPrefix(base, "http://127.0.0.1:") {
		return fmt.Errorf("local Ledger service unavailable")
	}
	suffix := uuid.NewString()
	approveID := "development:approve:" + suffix
	executeID := "development:execute:" + suffix
	observeID := "development:observe:" + suffix
	for _, g := range []governance.Grant{{ID: approveID, Subject: owner, Permission: "approve", TargetLedger: "target", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(30 * time.Minute)}, {ID: executeID, Subject: owner, Permission: "execute", TargetLedger: "target", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(30 * time.Minute)}, {ID: observeID, Subject: owner, Permission: "observe", TargetLedger: "target", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(30 * time.Minute)}} {
		if _, e = governance.ManageGrant(ctx, people, tenant, manager, "create", g, time.Now); e != nil {
			return fmt.Errorf("development authority: %w", e)
		}
	}
	nodeID := "development:change:" + suffix
	svc := kernel.NewService(target, planner.NewPlanner(target, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), nil)
	plan, e := svc.Plan(ctx, kernel.PlanRequest{ActorID: owner, Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": nodeID, "title": "Synthetic development change"}}}})
	if e != nil {
		return e
	}
	approval := "development:decision:" + suffix
	if _, e = governance.Approve(ctx, people, decisions, tenant, approveID, "target", approval, plan.ID, plan.Hash, owner, executeID, now.Add(10*time.Minute), time.Now); e != nil {
		return e
	}
	worker := exec.Command("node", "components/registry/dist/dev/execute.js")
	worker.Env = append(os.Environ(), "GARDEN_DEV_API="+base, "GARDEN_DEV_TOKEN="+credential, "GARDEN_DEV_RUNTIME_DSN="+schemaDSN(schemas[3]), "GARDEN_DEV_PLAN="+plan.ID, "GARDEN_DEV_PLAN_HASH="+plan.Hash, "GARDEN_DEV_APPROVAL="+approval, "GARDEN_DEV_NODE="+nodeID, "GARDEN_DEV_PEOPLE_API="+os.Getenv("GARDEN_DEV_PEOPLE_API"), "GARDEN_DEV_DECISION_API="+os.Getenv("GARDEN_DEV_DECISION_API"), "GARDEN_DEV_MANAGER="+manager)
	var output bytes.Buffer
	worker.Stdout = &output
	worker.Stderr = os.Stderr
	if e = worker.Run(); e != nil {
		return fmt.Errorf("interaction did not confirm; inspect Runtime Store before retrying")
	}
	var observed struct {
		Operation string `json:"operation"`
	}
	if e = json.Unmarshal(output.Bytes(), &observed); e != nil || observed.Operation == "" {
		return fmt.Errorf("effect outcome unresolved; inspect history before retrying")
	}
	observationID := "development:observation:" + suffix
	if _, e = governance.Observe(ctx, people, decisions, target, tenant, observeID, "target", observationID, plan.ID, plan.Hash, observed.Operation, time.Now); e != nil {
		return fmt.Errorf("effect confirmed; Decision observation unresolved: %w", e)
	}
	var result map[string]interface{}
	if e = json.Unmarshal(output.Bytes(), &result); e != nil {
		return e
	}
	result["observation"] = observationID
	return json.NewEncoder(os.Stdout).Encode(result)
}
