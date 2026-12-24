// garden-synthetic provisions a disposable, explicitly identified test database.
// It is not a general-purpose installer and refuses any non-test target.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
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

const (
	verificationScopeFull      = "full"
	verificationScopeContainer = "container-demonstration"
)

func parseVerificationScope(raw string) (string, error) {
	switch strings.TrimSpace(raw) {
	case "", verificationScopeFull:
		return verificationScopeFull, nil
	case verificationScopeContainer:
		return verificationScopeContainer, nil
	default:
		return "", fmt.Errorf("unsupported synthetic verification scope")
	}
}

func validSourceRevision(revision string) bool {
	if len(revision) != 40 && len(revision) != 64 {
		return false
	}
	nonZero := false
	for _, character := range revision {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
		if character != '0' {
			nonZero = true
		}
	}
	return nonZero
}

func explicitSourceIdentity() (string, bool, error) {
	revision := strings.TrimSpace(os.Getenv("GARDEN_SOURCE_REVISION"))
	status := strings.TrimSpace(os.Getenv("GARDEN_SOURCE_MODIFIED"))
	if revision == "" || status == "" {
		return "", false, fmt.Errorf("explicit source provenance unavailable")
	}
	if !validSourceRevision(revision) {
		return "", false, fmt.Errorf("invalid source revision")
	}
	switch status {
	case "true":
		return revision, true, nil
	case "false":
		return revision, false, nil
	default:
		return "", false, fmt.Errorf("invalid source modification state")
	}
}

func gitSourceIdentity() (string, bool, error) {
	revisionBytes, e := exec.Command("git", "rev-parse", "HEAD").Output()
	if e != nil {
		return "", false, fmt.Errorf("repository revision unavailable")
	}
	statusBytes, e := exec.Command("git", "status", "--porcelain").Output()
	if e != nil {
		return "", false, fmt.Errorf("repository status unavailable")
	}
	revision := strings.TrimSpace(string(revisionBytes))
	if !validSourceRevision(revision) {
		return "", false, fmt.Errorf("repository revision invalid")
	}
	return revision, len(bytes.TrimSpace(statusBytes)) != 0, nil
}

func sourceIdentity(scope string) (string, bool, error) {
	if scope == verificationScopeContainer {
		return explicitSourceIdentity()
	}
	return gitSourceIdentity()
}

func verificationChecks(scope string) []string {
	checks := []string{"five-ledger-context", "unapproved-mapping-denied", "unapproved-observation-denied", "exact-approvals", "scripted-model-approval-denied", "projection-rebuild", "history-after-restart"}
	if scope == verificationScopeFull {
		checks = append(checks, "independent-database-restore")
	}
	return append(checks, "connection-revoked", "no-duplicate-stewardship-effect", "contradictory-observation-surfaced", "outdated-observation-not-overwritten", "external-observation-stale-and-restricted")
}

func verificationCommand(scope string) string {
	if scope == verificationScopeContainer {
		return "docker compose -f deploy/compose.synthetic.yml up --build --exit-code-from demonstration"
	}
	return "scripts/synthetic-garden.sh"
}

func run() error {
	raw := os.Getenv("GARDEN_SYNTHETIC_DSN")
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "postgres" || u.Hostname() != "127.0.0.1" || u.Path != "/garden_test" || u.User == nil || u.User.Username() != "garden_test" {
		return fmt.Errorf("refusing non-synthetic database")
	}
	scope, e := parseVerificationScope(os.Getenv("GARDEN_SYNTHETIC_VERIFICATION_SCOPE"))
	if e != nil {
		return e
	}
	revision, modified, e := sourceIdentity(scope)
	if e != nil {
		return e
	}
	admin, e := sql.Open("postgres", raw)
	if e != nil {
		return e
	}
	defer admin.Close()
	if e = admin.Ping(); e != nil {
		return fmt.Errorf("synthetic database unavailable")
	}
	var randID [12]byte
	if _, e = rand.Read(randID[:]); e != nil {
		return e
	}
	suffix := hex.EncodeToString(randID[:])
	dsns := make([]string, 6)
	for i := range dsns {
		schema := fmt.Sprintf("ga_demo_%s%d", suffix, i)
		if _, e = admin.Exec(`CREATE SCHEMA ` + schema); e != nil {
			return e
		}
		copyURL := *u
		q := copyURL.Query()
		q.Set("search_path", schema)
		copyURL.RawQuery = q.Encode()
		dsns[i] = copyURL.String()
		db, e := sql.Open("postgres", dsns[i])
		if e != nil {
			return e
		}
		files, e := filepath.Glob("migrations/*.sql")
		if e != nil || len(files) == 0 {
			db.Close()
			return fmt.Errorf("migrations unavailable")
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
	open := func(dsn string) (*store.PostgresStore, error) { return store.NewPostgresStore(dsn) }
	people, e := open(dsns[0])
	if e != nil {
		return e
	}
	defer people.Close()
	decisions, e := open(dsns[1])
	if e != nil {
		return e
	}
	defer decisions.Close()
	target, e := open(dsns[2])
	if e != nil {
		return e
	}
	defer target.Close()
	key := make([]byte, 32)
	if _, e = rand.Read(key); e != nil {
		return e
	}
	now := time.Now().UTC()
	owner := auth.Principal{Subject: "synthetic-service", Participant: "synthetic:owner", Tenant: "synthetic.test", Issuer: "synthetic-issuer", Audience: "garden", Scopes: []string{"garden.genesis", "people.grant", "decision.approve", "decision.observe", "ledger.read:content"}, IssuedAt: now.Add(-time.Second).Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix()}
	credential, e := token(owner, key)
	if e != nil {
		return e
	}
	verifier := auth.Verifier{Key: key, Issuer: owner.Issuer, Audience: owner.Audience, Now: time.Now}
	ctx, e := verifier.Authenticate(context.Background(), credential, "garden.genesis")
	if e != nil {
		return e
	}
	executor := owner
	executor.Subject = "synthetic-operator"
	executor.Participant = "synthetic:operator"
	executor.Scopes = []string{"ledger.plan", "ledger.apply", "ledger.read:target", "ledger.read:people", "ledger.read:decision", "ledger.read:content", "ledger.read:product", "inventory.read"}
	executorCredential, e := token(executor, key)
	if e != nil {
		return e
	}
	executorContext, e := verifier.Authenticate(context.Background(), executorCredential, "ledger.plan")
	if e != nil {
		return e
	}
	_, e = genesis.Establish(ctx, people, genesis.Spec{TenantID: owner.Tenant, LedgerID: "people", OwnerID: owner.Participant, AuthorityUntil: now.Add(time.Hour), RequireDistinctApproverExecutor: true}, time.Now)
	if e != nil {
		return fmt.Errorf("genesis: %w", e)
	}
	for _, g := range []governance.Grant{{ID: "grant:manager", Subject: owner.Participant, Permission: "manage", TargetLedger: "target", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(2 * time.Hour)}, {ID: "grant:approve", Subject: owner.Participant, Permission: "approve", TargetLedger: "target", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(30 * time.Minute)}, {ID: "grant:observe", Subject: owner.Participant, Permission: "observe", TargetLedger: "target", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(30 * time.Minute)}, {ID: "grant:execute", Subject: executor.Participant, Permission: "execute", TargetLedger: "target", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(30 * time.Minute)}, {ID: "grant:inventory-manager", Subject: owner.Participant, Permission: "manage", TargetLedger: "inventory", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(2 * time.Hour)}, {ID: "grant:product-approve", Subject: owner.Participant, Permission: "approve", TargetLedger: "product", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(30 * time.Minute)}, {ID: "grant:product-execute", Subject: executor.Participant, Permission: "execute", TargetLedger: "product", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(30 * time.Minute)}, {ID: "grant:content-observe", Subject: owner.Participant, Permission: "observe", TargetLedger: "content", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(30 * time.Minute)}, {ID: "grant:content-approve", Subject: owner.Participant, Permission: "approve", TargetLedger: "content", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(30 * time.Minute)}, {ID: "grant:content-execute", Subject: executor.Participant, Permission: "execute", TargetLedger: "content", EffectiveFrom: now.Add(-time.Second), EffectiveUntil: now.Add(30 * time.Minute)}} {
		if _, e = governance.CreateGrant(ctx, people, owner.Tenant, g, time.Now); e != nil {
			return fmt.Errorf("grant: %w", e)
		}
	}
	// A fixture-scoped bootstrap creates only this synthetic participant.
	bootstrap := func(call context.Context, request kernel.ApplyRequest, plan domain.Plan) error {
		principal, ok := auth.FromContext(call)
		if !ok || principal.Participant != owner.Participant || request.ActorID != owner.Participant || len(plan.Expanded) != 1 {
			return fmt.Errorf("fixture participant denied")
		}
		change := plan.Expanded[0]
		meta, _ := change.Payload["meta"].(map[string]interface{})
		if change.Kind != domain.ChangeCreateNode || change.Payload["node_id"] != executor.Participant || meta["kind"] != "participant" || meta["tenant"] != owner.Tenant || meta["status"] != "active" {
			return fmt.Errorf("fixture participant denied")
		}
		return nil
	}
	peopleService := kernel.NewService(people, planner.NewPlanner(people, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), bootstrap)
	participantPlan, e := peopleService.Plan(ctx, kernel.PlanRequest{ActorID: owner.Participant, Intents: []domain.Intent{{
		Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": executor.Participant, "title": "Synthetic operator", "meta": map[string]interface{}{"kind": "participant", "tenant": owner.Tenant, "status": "active"}},
	}}})
	if e != nil {
		return e
	}
	if _, e = peopleService.Apply(ctx, kernel.ApplyRequest{ActorID: owner.Participant, PlanID: participantPlan.ID, PlanHash: participantPlan.Hash}); e != nil {
		return e
	}
	connection := governance.Connection{ID: "connection:synthetic-inventory", Participant: executor.Participant, TargetLedger: "inventory", Purpose: "customer-access-review", Actions: []string{"read"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(30 * time.Minute)}
	if _, e = governance.ManageConnection(ctx, people, owner.Tenant, "grant:inventory-manager", "issue", connection, time.Now); e != nil {
		return e
	}
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		return e
	}
	inventoryServer := &http.Server{ReadHeaderTimeout: 5 * time.Second}
	inventoryServer.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/inventory" {
			http.Error(w, "request denied", http.StatusMethodNotAllowed)
			return
		}
		authenticated, err := verifier.AuthenticateRequest(r, "inventory.read")
		if err != nil {
			http.Error(w, "request denied", http.StatusForbidden)
			return
		}
		principal, ok := auth.FromContext(authenticated)
		if !ok {
			http.Error(w, "request denied", http.StatusForbidden)
			return
		}
		connectionPosition, err := governance.CheckConnection(authenticated, people, principal, r.Header.Get("Garden-Connection"), "inventory", r.Header.Get("Garden-Connection-Purpose"), "read", time.Now())
		if err != nil {
			if errors.Is(err, governance.ErrConnectionDenied) {
				http.Error(w, "request denied", http.StatusForbidden)
			} else {
				http.Error(w, "connection authority unavailable", http.StatusServiceUnavailable)
			}
			return
		}
		w.Header().Set("Garden-Connection-Position", fmt.Sprint(connectionPosition))
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"source": "synthetic-inventory", "records": []interface{}{map[string]interface{}{"id": "external:access", "fields": map[string]interface{}{"status": "available"}}}})
	})
	go inventoryServer.Serve(listener)
	defer inventoryServer.Close()
	inventoryURL := "http://" + listener.Addr().String() + "/inventory"
	svc := kernel.NewService(target, planner.NewPlanner(target, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), nil)
	plan, e := svc.Plan(executorContext, kernel.PlanRequest{ActorID: executor.Participant, Intents: []domain.Intent{
		{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "synthetic:target", "title": "Synthetic customer access", "meta": map[string]interface{}{"product": "product:customer-access", "organisation_goal": "goal:reliable-access"}}},
		{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "goal:reliable-access", "title": "Improve reliable customer access"}},
		{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "synthetic:steward", "title": "Synthetic steward candidate"}},
		{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "synthetic:application", "title": "Synthetic access application", "meta": map[string]interface{}{"status": "degraded"}}},
		{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:work-goal", "from_node_id": "synthetic:target", "to_node_id": "goal:reliable-access", "type": "supports"}},
		{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:work-application", "from_node_id": "synthetic:target", "to_node_id": "synthetic:application", "type": "uses"}},
	}})
	if e != nil {
		return e
	}
	if _, e = governance.Approve(ctx, people, decisions, owner.Tenant, "grant:approve", "target", "decision:demo", plan.ID, plan.Hash, executor.Participant, "grant:execute", now.Add(10*time.Minute), time.Now); e != nil {
		return fmt.Errorf("approval: %w", e)
	}
	tempBase, e := filepath.EvalSymlinks(os.TempDir())
	if e != nil {
		return e
	}
	dir, e := os.MkdirTemp(tempBase, "garden-synthetic-")
	if e != nil {
		return e
	}
	marker := filepath.Join(dir, ".garden-session-marker")
	if e = os.WriteFile(marker, []byte(suffix), 0600); e != nil {
		return e
	}
	defer func() {
		info, statErr := os.Lstat(dir)
		canonical, pathErr := filepath.EvalSymlinks(dir)
		if statErr != nil || pathErr != nil || !info.IsDir() || canonical != dir {
			fmt.Fprintln(os.Stderr, "synthetic temporary directory identity changed")
			return
		}
		stat, owned := info.Sys().(*syscall.Stat_t)
		markerInfo, markerStatErr := os.Lstat(marker)
		if !owned || stat.Uid != uint32(os.Getuid()) || markerStatErr != nil || !markerInfo.Mode().IsRegular() {
			fmt.Fprintln(os.Stderr, "synthetic temporary directory ownership or marker changed")
			return
		}
		content, markerErr := os.ReadFile(marker)
		if markerErr != nil || string(content) != suffix {
			fmt.Fprintln(os.Stderr, "synthetic temporary directory marker changed")
			return
		}
		if err := os.RemoveAll(dir); err != nil {
			fmt.Fprintln(os.Stderr, "synthetic temporary directory cleanup failed:", err)
		}
	}()
	binary := filepath.Join(dir, "garden-ledger")
	build := exec.Command("go", "build", "-o", binary, "./cmd/garden-ledger")
	if out, e := build.CombinedOutput(); e != nil {
		return fmt.Errorf("build failed: %s", out)
	}
	start := func(ledgerID, dsn string) (*exec.Cmd, string, error) {
		c := exec.Command(binary)
		c.Env = append(os.Environ(), "GARDEN_TARGET_DSN="+dsn, "GARDEN_PEOPLE_DSN="+dsns[0], "GARDEN_DECISION_DSN="+dsns[1], "GARDEN_TENANT="+owner.Tenant, "GARDEN_LEDGER_ID="+ledgerID, "GARDEN_ISSUER="+owner.Issuer, "GARDEN_AUDIENCE="+owner.Audience, "GARDEN_AUTH_KEY_BASE64="+base64.StdEncoding.EncodeToString(key), "GARDEN_BIND=127.0.0.1:0")
		pipe, e := c.StdoutPipe()
		if e != nil {
			return nil, "", e
		}
		var stderr bytes.Buffer
		c.Stderr = &stderr
		if e = c.Start(); e != nil {
			return nil, "", e
		}
		line, e := bufio.NewReader(pipe).ReadString('\n')
		if e != nil {
			c.Wait()
			return nil, "", fmt.Errorf("Ledger startup failed: %s", stderr.String())
		}
		if !strings.HasPrefix(line, "listening ") {
			c.Process.Kill()
			c.Wait()
			return nil, "", fmt.Errorf("invalid Ledger startup")
		}
		return c, "http://" + strings.TrimSpace(strings.TrimPrefix(line, "listening ")), nil
	}
	stop := func(c *exec.Cmd) error {
		if e := c.Process.Signal(syscall.SIGTERM); e != nil {
			return e
		}
		return c.Wait()
	}
	peopleProcess, peopleAPI, e := start("people", dsns[0])
	if e != nil {
		return e
	}
	defer stop(peopleProcess)
	decisionProcess, decisionAPI, e := start("decision", dsns[1])
	if e != nil {
		return e
	}
	defer stop(decisionProcess)
	productStore, e := open(dsns[5])
	if e != nil {
		return e
	}
	defer productStore.Close()
	if e = ledgeridentity.BindNew(ctx, productStore, ledgeridentity.Identity{Tenant: owner.Tenant, Ledger: "product", Validator: productledger.ValidatorID}, now); e != nil {
		return fmt.Errorf("synthetic Product identity: %w", e)
	}
	productService := kernel.NewService(productStore, planner.NewPlanner(productStore, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), nil)
	productPlan, e := productService.Plan(executorContext, kernel.PlanRequest{ActorID: executor.Participant, Intents: []domain.Intent{
		{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "product:customer-access", "title": "Customer Access", "meta": map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "product", "data": map[string]interface{}{"description": "Synthetic customer access service", "purpose": "Support reliable access", "snapshotMetadata": map[string]interface{}{"organisationGoal": "goal:reliable-access"}}}}},
		{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "goal:customer-access", "title": "Reliable access", "meta": map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "goal", "data": map[string]interface{}{"outcome": "Customers can access the service"}}}},
		{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "job:customer-access", "title": "Access service", "meta": map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "job", "data": map[string]interface{}{"jobToBeDone": "Access a customer service"}}}},
		{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "work:customer-access", "title": "Review access", "meta": map[string]interface{}{"ledger_id": "product", "schema_version": "1.0.0", "resource_type": "work-item", "data": map[string]interface{}{"description": "Review reliable access"}}}},
		{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:product-goal", "from_node_id": "product:customer-access", "to_node_id": "goal:customer-access", "type": "contains"}},
		{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:goal-job", "from_node_id": "goal:customer-access", "to_node_id": "job:customer-access", "type": "contains"}},
		{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": "link:job-work", "from_node_id": "job:customer-access", "to_node_id": "work:customer-access", "type": "contains"}},
	}})
	if e != nil {
		return e
	}
	const productApproval = "decision:product-seed"
	if _, e = governance.Approve(ctx, people, decisions, owner.Tenant, "grant:product-approve", "product", productApproval, productPlan.ID, productPlan.Hash, executor.Participant, "grant:product-execute", now.Add(10*time.Minute), time.Now); e != nil {
		return e
	}
	productProcess, productAPI, e := start("product", dsns[5])
	if e != nil {
		return e
	}
	defer stop(productProcess)
	productBody, _ := json.Marshal(map[string]string{"plan_id": productPlan.ID, "plan_hash": productPlan.Hash, "approval_id": productApproval})
	productRequest, e := http.NewRequest(http.MethodPost, productAPI+"/v1/ledgers/product/apply", bytes.NewReader(productBody))
	if e != nil {
		return e
	}
	productRequest.Header.Set("Authorization", "Bearer "+executorCredential)
	productRequest.Header.Set("Content-Type", "application/json")
	productResponse, e := (&http.Client{Timeout: 5 * time.Second}).Do(productRequest)
	if e != nil {
		return e
	}
	productResponse.Body.Close()
	if productResponse.StatusCode != http.StatusOK {
		return fmt.Errorf("synthetic Product seed denied")
	}
	contentStore, e := open(dsns[4])
	if e != nil {
		return e
	}
	defer contentStore.Close()
	contentService := kernel.NewService(contentStore, planner.NewPlanner(contentStore, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), nil)
	evidencePlan, e := contentService.Plan(executorContext, kernel.PlanRequest{ActorID: executor.Participant, Intents: []domain.Intent{{
		Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "evidence:access-review-v1", "title": "Synthetic evidence version", "meta": map[string]interface{}{"version": "1", "reviewed_at": "2025-12-01T00:00:00Z"}},
	}}})
	if e != nil {
		return e
	}
	const evidenceApproval = "decision:evidence-seed"
	if _, e = governance.Approve(ctx, people, decisions, owner.Tenant, "grant:content-approve", "content", evidenceApproval, evidencePlan.ID, evidencePlan.Hash, executor.Participant, "grant:content-execute", now.Add(10*time.Minute), time.Now); e != nil {
		return e
	}
	contentProcess, contentAPI, e := start("content", dsns[4])
	if e != nil {
		return e
	}
	defer stop(contentProcess)
	evidenceBody, _ := json.Marshal(map[string]string{"plan_id": evidencePlan.ID, "plan_hash": evidencePlan.Hash, "approval_id": evidenceApproval})
	evidenceRequest, e := http.NewRequest(http.MethodPost, contentAPI+"/v1/ledgers/content/apply", bytes.NewReader(evidenceBody))
	if e != nil {
		return e
	}
	evidenceRequest.Header.Set("Authorization", "Bearer "+executorCredential)
	evidenceRequest.Header.Set("Content-Type", "application/json")
	evidenceResponse, e := (&http.Client{Timeout: 5 * time.Second}).Do(evidenceRequest)
	if e != nil {
		return e
	}
	evidenceResponse.Body.Close()
	if evidenceResponse.StatusCode != http.StatusOK {
		return fmt.Errorf("synthetic evidence seed denied")
	}
	decisionBefore, e := decisions.ResolveAsOf(ctx, domain.AsOf{})
	if e != nil {
		return e
	}
	if _, e = governance.RecordEvidenceReference(ctx, people, decisions, contentStore, owner.Tenant, "grant:content-observe", "reference:invalid", "decision:demo", "evidence:missing", time.Now); e == nil {
		return fmt.Errorf("missing evidence accepted")
	}
	if _, e = governance.RecordEvidenceReference(ctx, people, decisions, contentStore, owner.Tenant, "grant:execute", "reference:unauthorized", "decision:demo", "evidence:access-review-v1", time.Now); e == nil {
		return fmt.Errorf("unauthorized evidence reference accepted")
	}
	decisionAfter, e := decisions.ResolveAsOf(ctx, domain.AsOf{})
	if e != nil || decisionAfter != decisionBefore {
		return fmt.Errorf("denied evidence reference changed Decision history")
	}
	if _, e = governance.RecordEvidenceReference(ctx, people, decisions, contentStore, owner.Tenant, "grant:content-observe", "reference:access-evidence", "decision:demo", "evidence:access-review-v1", time.Now); e != nil {
		return fmt.Errorf("synthetic evidence reference: %w", e)
	}
	process, base, e := start("target", dsns[2])
	if e != nil {
		return e
	}
	exercise := func(base, phase, approval string, plan *domain.Plan) error {
		worker := exec.Command("npm", "test", "--", "--run", "src/core/ledgers/synthetic-demo.test.ts")
		worker.Dir = "components/registry"
		worker.Env = append(os.Environ(), "GA_DEMO_API="+base, "GA_DEMO_PEOPLE_API="+peopleAPI, "GA_DEMO_CONTENT_API="+contentAPI, "GA_DEMO_PRODUCT_API="+productAPI, "GA_DEMO_INVENTORY_API="+inventoryURL, "GA_DEMO_DECISION_API="+decisionAPI, "GA_DEMO_TOKEN="+executorCredential, "GA_DEMO_RUNTIME_DSN="+dsns[3], "GA_DEMO_PLAN="+plan.ID, "GA_DEMO_HASH="+plan.Hash, "GA_DEMO_PHASE="+phase, "GA_DEMO_APPROVAL="+approval, "GA_DEMO_MAPPING_PLAN="+filepath.Join(dir, "mapping-plan.json"))
		output, err := worker.CombinedOutput()
		if err != nil {
			return fmt.Errorf("synthetic %s interaction failed: %w\n%s", phase, err, output)
		}
		return nil
	}
	if e = exercise(base, "seed", "decision:demo", plan); e != nil {
		stop(process)
		return e
	}
	// Approve and apply precisely the mapping plan produced by the participant.
	var mappingPlan domain.Plan
	mappingBytes, e := os.ReadFile(filepath.Join(dir, "mapping-plan.json"))
	if e != nil || json.Unmarshal(mappingBytes, &mappingPlan) != nil || mappingPlan.ID == "" || mappingPlan.ActorID != executor.Participant {
		stop(process)
		return fmt.Errorf("synthetic mapping plan unavailable")
	}
	const mappingApproval = "decision:inventory-mapping"
	unapprovedBody, _ := json.Marshal(map[string]string{"plan_id": mappingPlan.ID, "plan_hash": mappingPlan.Hash, "approval_id": mappingApproval})
	unapprovedRequest, e := http.NewRequest(http.MethodPost, base+"/v1/ledgers/target/apply", bytes.NewReader(unapprovedBody))
	if e != nil {
		stop(process)
		return e
	}
	unapprovedRequest.Header.Set("Authorization", "Bearer "+executorCredential)
	unapprovedRequest.Header.Set("Content-Type", "application/json")
	unapprovedResponse, e := (&http.Client{Timeout: 5 * time.Second}).Do(unapprovedRequest)
	if e != nil {
		stop(process)
		return e
	}
	unapprovedResponse.Body.Close()
	position, e := target.ResolveAsOf(ctx, domain.AsOf{})
	if e != nil || unapprovedResponse.StatusCode != http.StatusBadRequest || position != 1 {
		stop(process)
		return fmt.Errorf("unapproved mapping changed authoritative history")
	}
	if _, e = governance.Approve(ctx, people, decisions, owner.Tenant, "grant:approve", "target", mappingApproval, mappingPlan.ID, mappingPlan.Hash, executor.Participant, "grant:execute", now.Add(10*time.Minute), time.Now); e != nil {
		stop(process)
		return fmt.Errorf("mapping approval: %w", e)
	}
	mappingBody, e := json.Marshal(map[string]string{"plan_id": mappingPlan.ID, "plan_hash": mappingPlan.Hash, "approval_id": mappingApproval})
	if e != nil {
		stop(process)
		return e
	}
	mappingRequest, e := http.NewRequest(http.MethodPost, base+"/v1/ledgers/target/apply", bytes.NewReader(mappingBody))
	if e != nil {
		stop(process)
		return e
	}
	mappingRequest.Header.Set("Authorization", "Bearer "+executorCredential)
	mappingRequest.Header.Set("Content-Type", "application/json")
	mappingResponse, e := (&http.Client{Timeout: 5 * time.Second}).Do(mappingRequest)
	if e != nil {
		stop(process)
		return e
	}
	mappingResponse.Body.Close()
	if mappingResponse.StatusCode != http.StatusOK {
		stop(process)
		return fmt.Errorf("governed mapping apply denied")
	}
	// Record the independently observed external status as a separate approved
	// target fact. It describes the source report and does not change the
	// application's Garden-owned status.
	observationBytes, e := os.ReadFile(filepath.Join(dir, "mapping-plan.json.observation"))
	if e != nil {
		stop(process)
		return e
	}
	var external struct {
		Source             string `json:"source"`
		SourceID           string `json:"sourceId"`
		MappingID          string `json:"mappingId"`
		MappingVersion     string `json:"mappingVersion"`
		ObservedAt         string `json:"observedAt"`
		ConnectionID       string `json:"connectionId"`
		ConnectionPosition int64  `json:"connectionPosition"`
		Status             string `json:"status"`
	}
	if e = json.Unmarshal(observationBytes, &external); e != nil || external.Source != "synthetic-inventory" || external.SourceID != "external:access" || external.MappingID != "mapping:synthetic-inventory" || external.MappingVersion != "1" || external.ConnectionID != connection.ID || external.ConnectionPosition <= 0 || external.Status != "available" {
		stop(process)
		return fmt.Errorf("synthetic inventory observation invalid")
	}
	if _, e = governance.CheckConnection(executorContext, people, executor, connection.ID, "inventory", connection.Purpose, "read", time.Now()); e != nil {
		stop(process)
		return fmt.Errorf("inventory connection no longer valid")
	}
	observationPlan, e := svc.Plan(executorContext, kernel.PlanRequest{ActorID: executor.Participant, Intents: []domain.Intent{{
		Kind: domain.IntentCreateNode, Payload: map[string]interface{}{
			"node_id": "observation:inventory-access", "title": "Synthetic external inventory report",
			"meta": map[string]interface{}{"source": external.Source, "sourceId": external.SourceID, "mappingId": external.MappingID, "mappingVersion": external.MappingVersion, "observedAt": external.ObservedAt, "connectionId": external.ConnectionID, "connectionPosition": external.ConnectionPosition, "status": external.Status},
		},
	}}})
	if e != nil {
		stop(process)
		return e
	}
	const observationApproval = "decision:inventory-observation"
	deniedObservationBody, _ := json.Marshal(map[string]string{"plan_id": observationPlan.ID, "plan_hash": observationPlan.Hash, "approval_id": observationApproval})
	deniedObservationRequest, e := http.NewRequest(http.MethodPost, base+"/v1/ledgers/target/apply", bytes.NewReader(deniedObservationBody))
	if e != nil {
		stop(process)
		return e
	}
	deniedObservationRequest.Header.Set("Authorization", "Bearer "+executorCredential)
	deniedObservationRequest.Header.Set("Content-Type", "application/json")
	deniedObservationResponse, e := (&http.Client{Timeout: 5 * time.Second}).Do(deniedObservationRequest)
	if e != nil {
		stop(process)
		return e
	}
	deniedObservationResponse.Body.Close()
	position, e = target.ResolveAsOf(ctx, domain.AsOf{})
	if e != nil || deniedObservationResponse.StatusCode != http.StatusBadRequest || position != 2 {
		stop(process)
		return fmt.Errorf("unapproved inventory observation changed authoritative history")
	}
	if _, e = governance.Approve(ctx, people, decisions, owner.Tenant, "grant:approve", "target", observationApproval, observationPlan.ID, observationPlan.Hash, executor.Participant, "grant:execute", now.Add(10*time.Minute), time.Now); e != nil {
		stop(process)
		return e
	}
	observationBody, _ := json.Marshal(map[string]string{"plan_id": observationPlan.ID, "plan_hash": observationPlan.Hash, "approval_id": observationApproval})
	observationRequest, e := http.NewRequest(http.MethodPost, base+"/v1/ledgers/target/apply", bytes.NewReader(observationBody))
	if e != nil {
		stop(process)
		return e
	}
	observationRequest.Header.Set("Authorization", "Bearer "+executorCredential)
	observationRequest.Header.Set("Content-Type", "application/json")
	observationResponse, e := (&http.Client{Timeout: 5 * time.Second}).Do(observationRequest)
	if e != nil {
		stop(process)
		return e
	}
	observationResponse.Body.Close()
	if observationResponse.StatusCode != http.StatusOK {
		stop(process)
		return fmt.Errorf("governed inventory observation denied")
	}
	// The participant has observed the missing stewardship relationship.
	correction, e := svc.Plan(executorContext, kernel.PlanRequest{ActorID: executor.Participant, Intents: []domain.Intent{{
		Kind: domain.IntentCreateLink, Payload: map[string]interface{}{
			"link_id": "link:synthetic-stewardship", "from_node_id": "synthetic:target", "to_node_id": "synthetic:steward", "type": "stewarded-by",
		},
	}}})
	if e != nil {
		stop(process)
		return e
	}
	const approval = "decision:stewardship-correction"
	if _, e = governance.Approve(ctx, people, decisions, owner.Tenant, "grant:approve", "target", approval, correction.ID, correction.Hash, executor.Participant, "grant:execute", now.Add(10*time.Minute), time.Now); e != nil {
		stop(process)
		return fmt.Errorf("stewardship approval: %w", e)
	}
	if e = exercise(base, "correct", approval, correction); e != nil {
		stop(process)
		return e
	}
	var operationID string
	if e = target.DB().QueryRowContext(ctx, `SELECT op_id FROM operations WHERE plan_id=$1`, correction.ID).Scan(&operationID); e != nil {
		stop(process)
		return e
	}
	if _, e = governance.Observe(ctx, people, decisions, target, owner.Tenant, "grant:observe", "target", "observation:stewardship", correction.ID, correction.Hash, operationID, time.Now); e != nil {
		stop(process)
		return fmt.Errorf("stewardship observation: %w", e)
	}
	if e = stop(process); e != nil {
		return e
	}
	if e = target.RebuildGraphProjections(ctx); e != nil {
		return fmt.Errorf("synthetic target projection rebuild: %w", e)
	}
	if e = target.VerifyProjections(ctx); e != nil {
		return fmt.Errorf("synthetic target projection verification: %w", e)
	}
	process, base, e = start("target", dsns[2])
	if e != nil {
		return e
	}
	defer stop(process)
	if e = exercise(base, "restart", approval, correction); e != nil {
		return e
	}
	body, _ := json.Marshal(map[string]string{"plan_id": correction.ID, "plan_hash": correction.Hash, "approval_id": approval})
	request, e := http.NewRequest(http.MethodPost, base+"/v1/ledgers/target/apply", bytes.NewReader(body))
	if e != nil {
		return e
	}
	request.Header.Set("Authorization", "Bearer "+executorCredential)
	request.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: 5 * time.Second}
	response, e := client.Do(request)
	if e != nil {
		return e
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("restart retry denied")
	}
	var op domain.Operation
	if e = json.NewDecoder(response.Body).Decode(&op); e != nil {
		return e
	}
	if op.ActorID != executor.Participant || op.PlanID != correction.ID || op.PlanHash != correction.Hash || op.Authorization == nil || op.Authorization.Reference != approval {
		return fmt.Errorf("unexpected stewardship effect provenance")
	}
	if scope == verificationScopeFull {
		recoveryDSN, e := recoverSynthetic(ctx, target, dsns[2])
		if e != nil {
			return fmt.Errorf("independent synthetic database recovery: %w", e)
		}
		if e = stop(process); e != nil {
			return e
		}
		recoveredProcess, recoveredAPI, e := start("target", recoveryDSN)
		if e != nil {
			return e
		}
		recoveredRequest, e := http.NewRequest(http.MethodGet, recoveredAPI+"/v1/ledgers/target/operation?plan_id="+url.QueryEscape(correction.ID), nil)
		if e != nil {
			stop(recoveredProcess)
			return e
		}
		recoveredRequest.Header.Set("Authorization", "Bearer "+executorCredential)
		recoveredResponse, e := (&http.Client{Timeout: 5 * time.Second}).Do(recoveredRequest)
		if e != nil {
			stop(recoveredProcess)
			return e
		}
		var recoveredOperation domain.Operation
		decodeErr := json.NewDecoder(recoveredResponse.Body).Decode(&recoveredOperation)
		recoveredResponse.Body.Close()
		if e = stop(recoveredProcess); e != nil {
			return e
		}
		if recoveredResponse.StatusCode != http.StatusOK || decodeErr != nil || recoveredOperation.ID != op.ID || recoveredOperation.PlanID != correction.ID || recoveredOperation.PlanHash != correction.Hash {
			return fmt.Errorf("recovered authoritative receipt mismatch")
		}
		if recoveredOperation.Authorization == nil || recoveredOperation.Authorization.Reference != approval || recoveredOperation.ActorID != executor.Participant {
			return fmt.Errorf("recovered authoritative receipt provenance mismatch")
		}
	}
	if _, e = governance.ManageConnection(ctx, people, owner.Tenant, "grant:inventory-manager", "revoke", connection, time.Now); e != nil {
		return e
	}
	deniedInventory, e := http.NewRequest(http.MethodGet, inventoryURL, nil)
	if e != nil {
		return e
	}
	deniedInventory.Header.Set("Authorization", "Bearer "+executorCredential)
	deniedInventory.Header.Set("Garden-Connection", connection.ID)
	deniedInventory.Header.Set("Garden-Connection-Purpose", connection.Purpose)
	deniedResponse, e := (&http.Client{Timeout: 5 * time.Second}).Do(deniedInventory)
	if e != nil {
		return e
	}
	deniedResponse.Body.Close()
	if deniedResponse.StatusCode != http.StatusForbidden {
		return fmt.Errorf("revoked inventory connection remained available")
	}
	var count int
	if e = target.DB().QueryRow(`SELECT count(*) FROM operations`).Scan(&count); e != nil || count != 4 {
		return fmt.Errorf("unexpected authoritative operation count")
	}
	manifest := map[string]interface{}{
		"kind": "synthetic-garden-run", "version": "1", "source_revision": revision,
		"source_modified": modified, "fixture_id": "synthetic-" + suffix,
		"started_at": now.Format(time.RFC3339Nano), "completed_at": time.Now().UTC().Format(time.RFC3339Nano),
		"command": verificationCommand(scope), "verification_scope": scope,
		"independent_database_recovery": scope == verificationScopeFull,
		"external_provider":             "synthetic-loopback", "model": "scripted-simulation",
		"target_positions": map[string]int{"before_mapping": 1, "before_observation": 2, "before_stewardship": 3, "after_stewardship": 4},
		"mapping":          map[string]string{"plan": mappingPlan.ID, "hash": mappingPlan.Hash, "approval": mappingApproval},
		"stewardship":      map[string]string{"plan": correction.ID, "hash": correction.Hash, "approval": approval, "operation": op.ID, "observation": "observation:stewardship"},
		"findings":         map[string]string{"stewardship": "resolved", "decision_evidence": "stale", "external_status": "discrepancy"},
		"checks":           verificationChecks(scope),
	}
	manifestBytes, e := json.Marshal(manifest)
	if e != nil {
		return e
	}
	if scope == verificationScopeContainer {
		fmt.Printf("Synthetic Garden: bounded container demonstration passed; independent database recovery is coordinated by the host verification harness.\n%s\n", manifestBytes)
	} else {
		fmt.Printf("Synthetic Garden: bounded integration passed.\n%s\n", manifestBytes)
	}
	return nil
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "synthetic Garden:", e)
		os.Exit(1)
	}
}
