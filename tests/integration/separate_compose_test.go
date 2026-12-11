package integration

// Optional disposable composition exercise. It creates only randomly named
// synthetic Compose projects and volumes; it never opens an existing Garden.
import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/store"
)

type separateComposeInput struct {
	tenant, issuer, peopleDSN, decisionDSN, productDSN, clientID, clientSecret, tempDir string
	people, decisions, product                                                          *store.PostgresStore
	owner                                                                               context.Context
	approveGrant, executeGrant, managerGrant, softwareSubject                           string
	now                                                                                 time.Time
}

func exerciseSeparateCompose(t *testing.T, in separateComposeInput) {
	t.Helper()
	issuer, err := url.Parse(in.issuer)
	if err != nil || issuer.Scheme != "http" || issuer.Hostname() != "127.0.0.1" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" {
		t.Fatal("separate composition accepts only the synthetic loopback issuer")
	}
	random := make([]byte, 12)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(random)
	ledgerProject, participantProject := "garden-ledger-test-"+suffix, "garden-participant-test-"+suffix
	providerName := "garden-provider-test-" + suffix
	providerPort := 20000 + int(binary.BigEndian.Uint16(random[:2]))%40000
	secureIssuer := fmt.Sprintf("https://127.0.0.1:%d", providerPort)
	images := []string{ledgerProject + "-ledger:latest", participantProject + "-participant:latest"}
	volumes := []string{"garden-test-tls-" + suffix, "garden-test-material-" + suffix, "garden-test-identity-" + suffix, "garden-test-runtime-" + suffix, "garden-test-signing-" + suffix, "garden-test-issuer-tls-" + suffix, "garden-test-issuer-trust-" + suffix}
	var created []string
	var compose string
	var composePrefix []string
	if path, err := exec.LookPath("docker-compose"); err == nil {
		compose = path
	} else {
		compose = "docker"
		composePrefix = []string{"compose"}
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	run := func(stdin string, env []string, program string, args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		c := exec.CommandContext(ctx, program, args...)
		c.Dir = root
		c.Env = append(os.Environ(), env...)
		if stdin != "" {
			c.Stdin = strings.NewReader(stdin)
		}
		out, err := c.CombinedOutput()
		return string(out), err
	}
	docker := func(stdin string, args ...string) (string, error) { return run(stdin, nil, "docker", args...) }
	env := []string{"GARDEN_TENANT=" + in.tenant, "GARDEN_LEDGER_ID=product", "GARDEN_ISSUER=" + secureIssuer, "GARDEN_AUDIENCE=garden-api", "GARDEN_TARGET_DSN=" + in.productDSN, "GARDEN_PEOPLE_DSN=" + in.peopleDSN, "GARDEN_DECISION_DSN=" + in.decisionDSN, "GARDEN_TLS_DIR=fixture_tls", "GARDEN_MATERIAL_DIR=fixture_material", "GARDEN_PARTICIPANT_DIR=fixture_identity", "GARDEN_PARTICIPANT_STATE_DIR=fixture_runtime", "GARDEN_PARTICIPANT_CACHE_ID=compose-software", "GARDEN_PRODUCT_API=https://127.0.0.1:1", "GARDEN_OIDC_ISSUER=" + secureIssuer, "GARDEN_OIDC_CLIENT_ID=" + in.clientID, "GARDEN_OIDC_SCOPE=ledger.read:product ledger.plan ledger.apply", "GARDEN_OIDC_SYNTHETIC_LOOPBACK=0", "GARDEN_CONNECTION_ID=connection:software", "GARDEN_CONNECTION_PURPOSE=synthetic-development"}
	ledgerOverlay := filepath.Join(in.tempDir, "separate-ledger.yml")
	participantOverlay := filepath.Join(in.tempDir, "separate-participant.yml")
	ledgerYAML := fmt.Sprintf("services:\n  ledger:\n    environment:\n      GARDEN_BIND: '127.0.0.1:0'\n      SSL_CERT_FILE: /run/issuer/issuer.crt\n    volumes:\n      - fixture_issuer_trust:/run/issuer:ro\nvolumes:\n  fixture_tls:\n    external: true\n    name: %s\n  fixture_material:\n    external: true\n    name: %s\n  fixture_issuer_trust:\n    external: true\n    name: %s\n", volumes[0], volumes[1], volumes[6])
	participantYAML := fmt.Sprintf("services:\n  participant:\n    environment:\n      NODE_EXTRA_CA_CERTS: ${GARDEN_TEST_TRUST_FILE:-/run/garden/service.crt}\nvolumes:\n  fixture_identity:\n    external: true\n    name: %s\n  fixture_runtime:\n    external: true\n    name: %s\n", volumes[2], volumes[3])
	if err = os.WriteFile(ledgerOverlay, []byte(ledgerYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(participantOverlay, []byte(participantYAML), 0600); err != nil {
		t.Fatal(err)
	}
	ledgerArgs := []string{"--project-name", ledgerProject, "-f", "deploy/compose.ledger.yml", "-f", "deploy/compose.hosted-security.yml", "-f", ledgerOverlay}
	participantArgs := []string{"--project-name", participantProject, "-f", "deploy/compose.participant.yml", "-f", "deploy/compose.participant-dpop.yml", "-f", "deploy/compose.participant-runtime.yml", "-f", participantOverlay}
	callCompose := func(environment []string, base []string, args ...string) (string, error) {
		all := append(append(append([]string{}, composePrefix...), base...), args...)
		return run("", environment, compose, all...)
	}
	callComposeInput := func(stdin string, environment []string, base []string, args ...string) (string, error) {
		all := append(append(append([]string{}, composePrefix...), base...), args...)
		return run(stdin, environment, compose, all...)
	}
	ledgerStarted, participantStarted, imagesVerified, providerStarted := false, false, false, false
	defer func() {
		if participantStarted {
			if out, e := callCompose(env, participantArgs, "down", "--remove-orphans"); e != nil {
				t.Errorf("participant fixture cleanup: %v %s", e, out)
			}
		}
		if ledgerStarted {
			if out, e := callCompose(env, ledgerArgs, "down", "--remove-orphans"); e != nil {
				t.Errorf("Ledger fixture cleanup: %v %s", e, out)
			}
		}
		if providerStarted {
			if out, e := docker("", "stop", providerName); e != nil {
				t.Errorf("synthetic TLS issuer cleanup: %v %s", e, out)
			}
			// Docker may return from stop before the --rm container releases its
			// mounts. Wait only for this fixture's exact container name.
			for i := 0; i < 50; i++ {
				if _, e := docker("", "inspect", providerName); e != nil {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
		for _, v := range created {
			var out string
			var e error
			for i := 0; i < 30; i++ {
				out, e = docker("", "volume", "rm", v)
				if e == nil {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if e != nil {
				t.Errorf("fixture volume cleanup: %v %s", e, out)
			}
		}
		if imagesVerified {
			for _, image := range images {
				if _, e := docker("", "image", "inspect", image); e == nil {
					if out, e := docker("", "image", "rm", image); e != nil {
						t.Errorf("fixture image cleanup: %v %s", e, out)
					}
				}
			}
		}
	}()
	for _, project := range []string{ledgerProject, participantProject} {
		out, e := docker("", "ps", "--all", "--filter", "label=com.docker.compose.project="+project, "--format", "{{.ID}}")
		if e != nil || strings.TrimSpace(out) != "" {
			t.Fatalf("synthetic project collision: %v", e)
		}
		for _, kind := range []string{"network", "volume"} {
			out, e = docker("", kind, "ls", "--filter", "label=com.docker.compose.project="+project, "--format", "{{.Name}}")
			if e != nil || strings.TrimSpace(out) != "" {
				t.Fatalf("synthetic project resource collision: %v", e)
			}
		}
	}
	for _, v := range volumes {
		if _, e := docker("", "volume", "inspect", v); e == nil {
			t.Fatal("synthetic volume collision")
		}
		out, e := docker("", "volume", "create", v)
		if e != nil || strings.TrimSpace(out) != v {
			t.Fatalf("synthetic volume creation: %v %s", e, out)
		}
		created = append(created, v)
	}
	for _, image := range images {
		if _, e := docker("", "image", "inspect", image); e == nil {
			t.Fatal("synthetic image collision")
		}
	}
	imagesVerified = true
	if _, e := docker("", "inspect", providerName); e == nil {
		t.Fatal("synthetic issuer container collision")
	}
	outerProvider := os.Getenv("GARDEN_TEST_OIDC_RESTART_CONTAINER")
	providerImage, err := docker("", "inspect", "--format", "{{.Config.Image}}", outerProvider)
	if err != nil || strings.TrimSpace(providerImage) == "" {
		t.Fatalf("synthetic issuer image unavailable: %v", err)
	}
	providerImage = strings.TrimSpace(providerImage)
	// Separate issuer and Ledger TLS keys exist only in their own fixture
	// volumes. The Ledger and participant receive public trust material only.
	var out string
	for _, volume := range []string{volumes[0], volumes[5]} {
		out, err = docker("", "run", "--rm", "--user", "0:0", "-v", volume+":/data", "postgres:17", "sh", "-c", `set -eu; umask 077; openssl req -x509 -newkey rsa:2048 -nodes -keyout /data/service.key -out /data/service.crt -days 1 -subj /CN=garden-synthetic -addext subjectAltName=IP:127.0.0.1 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,digitalSignature,keyCertSign -addext extendedKeyUsage=serverAuth >/dev/null 2>&1; chown 65532:65532 /data /data/service.key /data/service.crt; chmod 700 /data; chmod 600 /data/service.key; chmod 644 /data/service.crt`)
		if err != nil {
			t.Fatalf("synthetic TLS setup: %v %s", err, out)
		}
	}
	out, err = docker("", "run", "--rm", "--user", "0:0", "-v", volumes[5]+":/issuer:ro", "-v", volumes[6]+":/trust", "postgres:17", "sh", "-c", "set -eu; cp /issuer/service.crt /trust/issuer.crt; chown 65532:65532 /trust /trust/issuer.crt; chmod 700 /trust; chmod 644 /trust/issuer.crt")
	if err != nil {
		t.Fatalf("Ledger issuer trust setup: %v %s", err, out)
	}
	out, err = docker("", "run", "--rm", "--user", "0:0", "-v", volumes[0]+":/ledger:ro", "-v", volumes[5]+":/issuer:ro", "-v", volumes[6]+":/trust:ro", "postgres:17", "sh", "-c", `set -eu; test ! -e /trust/service.key; l=$(openssl x509 -in /ledger/service.crt -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256); i=$(openssl x509 -in /issuer/service.crt -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256); test "$l" != "$i"`)
	if err != nil {
		t.Fatalf("synthetic issuer and Ledger key separation: %v %s", err, out)
	}
	out, err = docker("", "run", "--rm", "--user", "0:0", "-v", volumes[4]+":/data", "postgres:17", "sh", "-c", "chown 65532:65532 /data; chmod 700 /data")
	if err != nil {
		t.Fatalf("synthetic signing directory: %v %s", err, out)
	}
	out, err = docker("", "run", "--rm", "-v", volumes[4]+":/data", providerImage, "-generate-key", "/data/signing.pem")
	if err != nil {
		t.Fatalf("synthetic signing key: %v %s", err, out)
	}
	binding := governance.IdentityBinding{ID: "binding:compose-tls-" + suffix, Issuer: secureIssuer, Subject: in.softwareSubject, Participant: "software:garden-agent", AllowedScopes: []string{"ledger.read:product", "ledger.plan", "ledger.apply"}, EffectiveFrom: in.now.Add(-time.Minute), EffectiveUntil: in.now.Add(10 * time.Minute)}
	if _, err = governance.ManageIdentityBinding(in.owner, in.people, in.tenant, in.managerGrant, "product", "issue", binding, func() time.Time { return in.now }); err != nil {
		t.Fatalf("synthetic TLS identity binding: %v", err)
	}
	providerEnv := []string{"GARDEN_OIDC_REFERENCE_PROFILE=synthetic", "GARDEN_OIDC_BIND=127.0.0.1:" + fmt.Sprint(providerPort), "GARDEN_OIDC_ISSUER=" + secureIssuer, "GARDEN_OIDC_AUDIENCE=garden-api", "GARDEN_OIDC_KEY_FILE=/run/signing/signing.pem", "GARDEN_OIDC_TLS_CERT_FILE=/run/tls/service.crt", "GARDEN_OIDC_TLS_KEY_FILE=/run/tls/service.key", "GARDEN_OIDC_HUMAN_USERNAME=synthetic-human", "GARDEN_OIDC_HUMAN_PASSWORD=synthetic-password", "GARDEN_OIDC_HUMAN_SUBJECT=person:synthetic", "GARDEN_OIDC_HUMAN_CLIENT_ID=synthetic-human-client", "GARDEN_OIDC_HUMAN_REDIRECT_URI=http://127.0.0.1:18080/callback", "GARDEN_OIDC_HUMAN_SCOPES=ledger.read:product", "GARDEN_OIDC_SOFTWARE_CLIENT_ID=" + in.clientID, "GARDEN_OIDC_SOFTWARE_CLIENT_SECRET=" + in.clientSecret, "GARDEN_OIDC_SOFTWARE_SUBJECT=" + in.softwareSubject, "GARDEN_OIDC_SOFTWARE_SCOPES=ledger.read:product,ledger.plan,ledger.apply", "GARDEN_OIDC_SERVICE_CLIENT_ID=synthetic-service-client", "GARDEN_OIDC_SERVICE_CLIENT_SECRET=synthetic-service-secret", "GARDEN_OIDC_SERVICE_SUBJECT=service:synthetic", "GARDEN_OIDC_SERVICE_SCOPES=ledger.read:product"}
	providerArgs := []string{"run", "--detach", "--rm", "--network", "host", "--name", providerName, "-v", volumes[5] + ":/run/tls:ro", "-v", volumes[4] + ":/run/signing:ro"}
	for _, pair := range providerEnv {
		name, _, _ := strings.Cut(pair, "=")
		providerArgs = append(providerArgs, "-e", name)
	}
	providerArgs = append(providerArgs, providerImage)
	startProvider := func() {
		t.Helper()
		output, e := run("", providerEnv, "docker", providerArgs...)
		if e != nil {
			t.Fatalf("synthetic TLS issuer start: %v %s", e, output)
		}
		providerStarted = true
		for i := 0; i < 40; i++ {
			_, e = docker("", "run", "--rm", "--network", "host", "-v", volumes[5]+":/run/tls:ro", "-e", "SSL_CERT_FILE=/run/tls/service.crt", providerImage, "-healthcheck", secureIssuer+"/healthz")
			if e == nil {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatal("synthetic TLS issuer unavailable")
	}
	startProvider()
	// Only synthetic credentials are streamed to the current fixture volume; no
	// credential is put into an argument, image layer or log.
	out, err = docker(in.clientSecret, "run", "--rm", "-i", "--user", "0:0", "-v", volumes[2]+":/data", "postgres:17", "sh", "-c", "umask 077; cat > /data/oauth-client-secret; chown 65532:65532 /data/oauth-client-secret /data; chmod 700 /data")
	if err != nil {
		t.Fatalf("participant fixture setup: %v %s", err, out)
	}
	out, err = docker("", "run", "--rm", "--user", "0:0", "-v", volumes[0]+":/ledger:ro", "-v", volumes[6]+":/issuer:ro", "-v", volumes[2]+":/data", "postgres:17", "sh", "-c", "set -eu; cat /ledger/service.crt /issuer/issuer.crt > /data/service.crt; cp /issuer/issuer.crt /data/issuer-only.crt; chown 65532:65532 /data/service.crt /data/issuer-only.crt; chmod 644 /data/service.crt /data/issuer-only.crt")
	if err != nil {
		t.Fatalf("participant TLS trust setup: %v %s", err, out)
	}
	out, err = docker("", "run", "--rm", "--user", "0:0", "-v", volumes[3]+":/data", "postgres:17", "sh", "-c", "chown 65532:65532 /data; chmod 700 /data")
	if err != nil {
		t.Fatalf("participant runtime setup: %v %s", err, out)
	}
	ledgerStarted = true
	if out, err = callCompose(env, ledgerArgs, "up", "--detach", "--build", "ledger"); err != nil {
		t.Fatalf("separate Ledger composition: %v %s", err, out)
	}
	participantStarted = true
	if out, err = callCompose(env, participantArgs, "build", "participant"); err != nil {
		t.Fatalf("participant image build: %v %s", err, out)
	}
	if out, err = callCompose(env, participantArgs, "run", "--rm", "--no-deps", "-v", volumes[2]+":/writer", "participant", "dpop-init", "/writer/dpop.pem"); err != nil {
		t.Fatalf("participant key setup: %v %s", err, out)
	}
	addressPattern := regexp.MustCompile(`listening (127\.0\.0\.1:[0-9]+)`)
	address := func() string {
		t.Helper()
		for i := 0; i < 80; i++ {
			out, e := callCompose(env, ledgerArgs, "logs", "--no-color", "ledger")
			if e == nil {
				m := addressPattern.FindStringSubmatch(out)
				if len(m) == 2 {
					return "https://" + m[1]
				}
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatal("Ledger fixture did not report a listener")
		return ""
	}
	current := address()
	participant := func(origin, command string) (string, error) {
		values := append(append([]string{}, env...), "GARDEN_PRODUCT_API="+origin)
		return callCompose(values, participantArgs, "run", "--rm", "--no-deps", "participant", command, "product:standalone")
	}
	out, err = participant(current, "runtime-refresh")
	if err != nil || !strings.Contains(out, `"state":"fresh"`) || !strings.Contains(out, `"authoritative":false`) {
		t.Fatalf("separate participant refresh: %v %s", err, out)
	}
	// The actual hosted API must reject a direct request without authentication
	// and a separately authenticated participant without connection permission.
	probe := `fetch(process.argv[1]).then(r=>{if(r.status!==401)process.exit(1)}).catch(()=>process.exit(2))`
	out, err = docker("", "run", "--rm", "--network", "host", "-v", volumes[0]+":/trust:ro", "-e", "NODE_EXTRA_CA_CERTS=/trust/service.crt", "--entrypoint", "node", images[1], "-e", probe, current+"/v1/ledgers/product/node?id=product%3Astandalone")
	if err != nil {
		t.Fatalf("unauthenticated hosted request was not rejected: %v %s", err, out)
	}
	noConnection := append(append([]string{}, env...), "GARDEN_PRODUCT_API="+current, "GARDEN_CONNECTION_ID=", "GARDEN_CONNECTION_PURPOSE=")
	if out, err = callCompose(noConnection, participantArgs, "run", "--rm", "--no-deps", "participant", "tree", "product:standalone"); err == nil {
		t.Fatalf("authenticated request bypassed connection policy: %s", out)
	}
	badValues := append(append([]string{}, env...), "GARDEN_PRODUCT_API="+current, "GARDEN_CONNECTION_PURPOSE=wrong-purpose")
	out, err = callCompose(badValues, participantArgs, "run", "--rm", "--no-deps", "participant", "runtime-refresh", "product:standalone")
	if err != nil || !strings.Contains(out, `"state":"restricted"`) || !strings.Contains(out, `"context":null`) {
		t.Fatalf("separate connection denial: %v %s", err, out)
	}
	out, err = participant(current, "runtime-refresh")
	if err != nil || !strings.Contains(out, `"state":"fresh"`) {
		t.Fatalf("separate connection recovery: %v %s", err, out)
	}
	wrongTrust := append(append([]string{}, env...), "GARDEN_PRODUCT_API="+current, "GARDEN_TEST_TRUST_FILE=/run/garden/issuer-only.crt")
	out, err = callCompose(wrongTrust, participantArgs, "run", "--rm", "--no-deps", "participant", "runtime-refresh", "product:standalone")
	if err != nil || !strings.Contains(out, `"state":"stale"`) {
		t.Fatalf("untrusted Ledger TLS did not fail closed: %v %s", err, out)
	}
	out, err = participant(current, "runtime-refresh")
	if err != nil || !strings.Contains(out, `"state":"fresh"`) {
		t.Fatalf("participant TLS trust recovery: %v %s", err, out)
	}
	// Establish a bounded Work Item through the hosted plan/approval/effect path.
	values := append(append([]string{}, env...), "GARDEN_PRODUCT_API="+current)
	runParticipant := func(input string, args ...string) (string, error) {
		return callComposeInput(input, values, participantArgs, append([]string{"run", "--rm", "--no-deps", "-T", "participant"}, args...)...)
	}
	decode := func(output string, value interface{}) bool {
		for _, line := range strings.Split(output, "\n") {
			if strings.HasPrefix(line, "{") && json.Unmarshal([]byte(line), value) == nil {
				return true
			}
		}
		return false
	}
	const productID, workID = "product:standalone", "work:offline-draft"
	seed := `{"intents":[
		{"kind":"CreateNode","payload":{"node_id":"goal:offline-draft","title":"Verify drafts","meta":{"ledger_id":"product","schema_version":"1.0.0","resource_type":"goal","data":{"outcome":"Governed reconciliation"}}}},
		{"kind":"CreateNode","payload":{"node_id":"job:offline-draft","title":"Reconcile draft","meta":{"ledger_id":"product","schema_version":"1.0.0","resource_type":"job","data":{"jobToBeDone":"Retain a draft across interruption"}}}},
		{"kind":"CreateNode","payload":{"node_id":"work:offline-draft","title":"Draft Work Item","meta":{"ledger_id":"product","schema_version":"1.0.0","resource_type":"work-item","data":{"description":"Original description"}}}},
		{"kind":"CreateLink","payload":{"link_id":"link:offline-goal","from_node_id":"product:standalone","to_node_id":"goal:offline-draft","type":"contains"}},
		{"kind":"CreateLink","payload":{"link_id":"link:offline-job","from_node_id":"goal:offline-draft","to_node_id":"job:offline-draft","type":"contains"}},
		{"kind":"CreateLink","payload":{"link_id":"link:offline-work","from_node_id":"job:offline-draft","to_node_id":"work:offline-draft","type":"contains"}}
	]}`
	applyFixture := func(intents, approval string) {
		t.Helper()
		output, e := runParticipant(intents, "plan")
		var fixturePlan domain.Plan
		if e != nil || !decode(output, &fixturePlan) || fixturePlan.ID == "" {
			t.Fatalf("fixture plan: %v %s", e, output)
		}
		if _, e = governance.Approve(in.owner, in.people, in.decisions, in.tenant, in.approveGrant, "product", approval, fixturePlan.ID, fixturePlan.Hash, "software:garden-agent", in.executeGrant, in.now.Add(5*time.Minute), func() time.Time { return in.now }); e != nil {
			t.Fatal(e)
		}
		if output, e = runParticipant("", "apply", fixturePlan.ID, fixturePlan.Hash, approval); e != nil {
			t.Fatalf("fixture apply: %v %s", e, output)
		}
	}
	applyFixture(seed, "approval:offline-draft-seed")
	// An authenticated request with an obsolete expected position must fail.
	if out, err = runParticipant(strings.Replace(seed, `{"intents":`, `{"expected_position":0,"intents":`, 1), "plan"); err == nil {
		t.Fatalf("Ledger accepted obsolete expected position: %s", out)
	}
	if out, err = runParticipant("", "runtime-refresh", productID, workID); err != nil || !strings.Contains(out, `"state":"fresh"`) {
		t.Fatalf("Work Item refresh: %v %s", err, out)
	}
	const draftDescription = "Changed through separate compositions"
	out, err = callComposeInput(draftDescription, values, participantArgs, "run", "--rm", "--no-deps", "-T", "-e", "GARDEN_PRODUCT_API=", "participant", "runtime-draft", productID, workID)
	var captured struct {
		State          string `json:"state"`
		DraftID        string `json:"draftId"`
		SourcePosition int64  `json:"sourcePosition"`
	}
	if err != nil || !decode(out, &captured) || captured.State != "provisional" || captured.DraftID == "" {
		t.Fatalf("offline Work Item draft capture: %v %s", err, out)
	}
	applyFixture(`{"intents":[{"kind":"CreateNode","payload":{"node_id":"product:independent-draft-test","title":"Independent Product","meta":{"ledger_id":"product","schema_version":"1.0.0","resource_type":"product","data":{"description":"Changes Ledger position outside the selected session","purpose":"Exercise stale context"}}}}]}`, "approval:independent-draft-test")
	out, err = runParticipant("", "runtime-draft-plan", productID, workID, captured.DraftID)
	var stale struct {
		State    string `json:"state"`
		Position int64  `json:"position"`
	}
	if err != nil || !decode(out, &stale) || stale.State != "stale" || stale.Position != captured.SourcePosition+1 {
		t.Fatalf("stale draft did not require review of the new position: %v %s", err, out)
	}
	out, err = runParticipant("", "runtime-draft-plan", productID, workID, captured.DraftID, fmt.Sprint(stale.Position))
	var planned struct {
		State string      `json:"state"`
		Plan  domain.Plan `json:"plan"`
	}
	if err != nil || !decode(out, &planned) || planned.State != "planned" || planned.Plan.ActorID != "software:garden-agent" || planned.Plan.AsOfSeq == nil || *planned.Plan.AsOfSeq != stale.Position {
		t.Fatalf("separate draft plan: %v %s", err, out)
	}
	plan := planned.Plan
	before, err := in.product.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = callCompose(values, participantArgs, "run", "--rm", "--no-deps", "participant", "apply", plan.ID, plan.Hash, "missing"); err == nil {
		t.Fatal("separate participant bypassed approval")
	}
	after, err := in.product.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil || after != before {
		t.Fatal("denied separate participant changed history")
	}
	if _, err = governance.Approve(in.owner, in.people, in.decisions, in.tenant, in.approveGrant, "product", "approval:separate-compose", plan.ID, plan.Hash, "software:garden-agent", in.executeGrant, in.now.Add(5*time.Minute), func() time.Time { return in.now }); err != nil {
		t.Fatal(err)
	}
	apply := func() (string, error) {
		return callCompose(values, participantArgs, "run", "--rm", "--no-deps", "participant", "runtime-apply", plan.ID, plan.Hash, "approval:separate-compose")
	}
	type coordinatedReceipt struct {
		State       string `json:"state"`
		StagingID   string `json:"stagingId"`
		OperationID string `json:"operationId"`
	}
	parseReceipt := func(output string) coordinatedReceipt {
		for _, line := range strings.Split(output, "\n") {
			var receipt coordinatedReceipt
			if strings.HasPrefix(line, "{") && json.Unmarshal([]byte(line), &receipt) == nil && receipt.StagingID != "" {
				return receipt
			}
		}
		return coordinatedReceipt{}
	}
	// Drop the successful apply response and prevent history access only in this
	// first client. The service and its authentication are unchanged.
	fault := `const send = globalThis.fetch;
globalThis.fetch = async (input, options) => {
  const path = new URL(input instanceof Request ? input.url : input).pathname;
  if (path === '/v1/ledgers/product/operation') throw new Error('Synthetic history outage');
  const reply = await send(input, options);
  if (path === '/v1/ledgers/product/apply' && reply.ok) {
    await reply.arrayBuffer();
    throw new Error('Synthetic committed response loss');
  }
  return reply;
};`
	faultOption := "NODE_OPTIONS=--import=data:text/javascript;base64," + base64.StdEncoding.EncodeToString([]byte(fault))
	out, err = callCompose(values, participantArgs, "run", "--rm", "--no-deps", "-e", faultOption, "participant", "runtime-apply", plan.ID, plan.Hash, "approval:separate-compose")
	unknown := parseReceipt(out)
	if err != nil || unknown.State != "unknown" || unknown.OperationID != "" {
		t.Fatalf("committed response loss: %v %s", err, out)
	}
	after, err = in.product.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil || after != before+1 {
		t.Fatalf("committed response loss changed the Ledger position from %v to %v: %v", before, after, err)
	}
	out, err = apply()
	receipt := parseReceipt(out)
	if err != nil || receipt.State != "confirmed" || receipt.OperationID == "" || receipt.StagingID != unknown.StagingID {
		t.Fatalf("participant runtime apply: %v %s", err, out)
	}
	out, err = apply()
	if err != nil || parseReceipt(out) != receipt {
		t.Fatalf("participant runtime receipt after process restart: %v %s", err, out)
	}
	after, err = in.product.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil || after != before+1 {
		t.Fatalf("participant runtime apply changed the Ledger position from %v to %v: %v", before, after, err)
	}
	out, err = runParticipant("", "runtime-draft-plan", productID, workID, captured.DraftID)
	if err != nil || !strings.Contains(out, `"state":"conflict"`) {
		t.Fatalf("draft must conflict with the changed Work Item: %v %s", err, out)
	}
	out, err = callCompose(values, participantArgs, "run", "--rm", "--no-deps", "participant", "history", plan.ID)
	var operation domain.Operation
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "{") && json.Unmarshal([]byte(line), &operation) == nil && operation.ID != "" {
			break
		}
	}
	if err != nil || operation.ID != receipt.OperationID || operation.ActorID != "software:garden-agent" || operation.Authorization == nil || operation.Authorization.ConnectionID != "connection:software" {
		t.Fatalf("separate approved effect: %v %s", err, out)
	}
	if out, err = docker("", "stop", providerName); err != nil {
		t.Fatalf("synthetic issuer stop: %v %s", err, out)
	}
	providerStarted = false
	removed := false
	for i := 0; i < 50; i++ {
		if _, e := docker("", "inspect", providerName); e != nil {
			removed = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !removed {
		t.Fatal("synthetic issuer did not release its name")
	}
	out, err = participant(current, "runtime-refresh")
	if err != nil || !strings.Contains(out, `"state":"stale"`) {
		t.Fatalf("issuer outage did not retain stale context: %v %s", err, out)
	}
	startProvider()
	out, err = participant(current, "runtime-refresh")
	if err != nil || !strings.Contains(out, `"state":"fresh"`) {
		t.Fatalf("participant issuer recovery: %v %s", err, out)
	}
	if os.Getenv("GARDEN_TEST_COMPOSE_RESOURCE") == "1" {
		// This is a bounded synthetic smoke workload, not a capacity test or
		// evidence for an operational identity-provider sizing decision.
		ledgerID, e := callCompose(env, ledgerArgs, "ps", "-q", "ledger")
		if e != nil {
			t.Fatalf("Ledger resource identity: %v", e)
		}
		providerID := providerName
		project, e := docker("", "inspect", "--format", `{{ index .Config.Labels "com.docker.compose.project" }}`, outerProvider)
		if e != nil {
			t.Fatalf("identity resource project: %v", e)
		}
		databaseID, e := docker("", "ps", "--filter", "label=com.docker.compose.project="+strings.TrimSpace(project), "--filter", "label=com.docker.compose.service=database", "--format", "{{.ID}}")
		if e != nil || strings.TrimSpace(databaseID) == "" {
			t.Fatal("synthetic database resource unavailable")
		}
		sample := func() (string, error) {
			ids := []string{strings.TrimSpace(ledgerID), providerID, strings.TrimSpace(databaseID)}
			args := append([]string{"stats", "--no-stream", "--format", `{{.Name}} CPU={{.CPUPerc}} Memory={{.MemUsage}}`}, ids...)
			metrics, e := docker("", args...)
			if e != nil {
				return "", fmt.Errorf("synthetic resource sample: %w", e)
			}
			return strings.TrimSpace(metrics), nil
		}
		info, e := docker("", "info", "--format", `architecture={{.Architecture}} memory_bytes={{.MemTotal}} cpus={{.NCPU}}`)
		if e != nil {
			t.Fatalf("synthetic resource host: %v", e)
		}
		t.Log(strings.TrimSpace(info))
		baseline, e := sample()
		if e != nil {
			t.Fatal(e)
		}
		t.Logf("synthetic resource sample post-interaction baseline:\n%s", baseline)
		var wg sync.WaitGroup
		failures := make(chan error, 4)
		started := time.Now()
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 3; j++ {
					result, e := participant(current, "tree")
					if e != nil || !strings.Contains(result, "product:standalone") {
						failures <- fmt.Errorf("synthetic workload failed")
						return
					}
				}
			}()
		}
		time.Sleep(500 * time.Millisecond)
		metrics, sampleErr := sample()
		wg.Wait()
		close(failures)
		if sampleErr != nil {
			t.Fatal(sampleErr)
		}
		t.Logf("synthetic resource sample during four clients, up to twelve small tree reads:\n%s", metrics)
		for e := range failures {
			t.Fatal(e)
		}
		t.Logf("synthetic read workload duration: %s", time.Since(started).Round(time.Millisecond))
	}
	if out, err = callCompose(env, ledgerArgs, "stop", "ledger"); err != nil {
		t.Fatalf("separate Ledger stop: %v %s", err, out)
	}
	out, err = participant(current, "runtime-show")
	if err != nil || !strings.Contains(out, `"state":"stale"`) {
		t.Fatalf("participant offline state: %v %s", err, out)
	}
	// Remove only this project's stopped service; durable authority is in the
	// independently scoped PostgreSQL fixture and participant state in its volume.
	if out, err = callCompose(env, ledgerArgs, "rm", "-f", "ledger"); err != nil {
		t.Fatalf("separate Ledger replacement: %v %s", err, out)
	}
	if out, err = callCompose(env, ledgerArgs, "up", "--detach", "ledger"); err != nil {
		t.Fatalf("separate Ledger restart: %v %s", err, out)
	}
	current = address()
	out, err = participant(current, "runtime-refresh")
	if err != nil || !strings.Contains(out, `"state":"fresh"`) {
		t.Fatalf("participant refresh after Ledger restart: %v %s", err, out)
	}
	if !strings.Contains(out, "Changed through separate compositions") {
		t.Fatal("separate authoritative change missing after restart")
	}
	values = append(append([]string{}, env...), "GARDEN_PRODUCT_API="+current)
	history, err := callCompose(values, participantArgs, "run", "--rm", "--no-deps", "participant", "history", plan.ID)
	if err != nil || !strings.Contains(history, operation.ID) || !strings.Contains(history, "connection:software") {
		t.Fatalf("separate operation history after restart: %v %s", err, history)
	}
	// Revoke the distinct HTTPS identity only after verifying historical recovery.
	if _, err = governance.ManageIdentityBinding(in.owner, in.people, in.tenant, in.managerGrant, "product", "revoke", binding, func() time.Time { return in.now }); err != nil {
		t.Fatal(err)
	}
	out, err = runParticipant("", "runtime-draft-plan", productID, workID, captured.DraftID)
	if err != nil || !strings.Contains(out, `"state":"restricted"`) {
		t.Fatalf("revoked participant retained draft planning access: %v %s", err, out)
	}
	after, err = in.product.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil || after != before+1 {
		t.Fatalf("revoked participant changed Product history: %v %v", after, err)
	}
	t.Logf("separate synthetic hosted-profile Compose projects %s and %s: HTTPS trust, DPoP, connection denial, exact approval, authoritative effect and issuer/Ledger restarts passed", ledgerProject, participantProject)
}
