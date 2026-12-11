package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

var syntheticContainerID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var syntheticFixtureID = regexp.MustCompile(`^[a-f0-9]{32}$`)
var syntheticSchema = regexp.MustCompile(`^ga_demo_[a-f0-9]{24}[0-9]$`)

type syntheticRecoveryEnv struct {
	sourceID, recoveryID, fixture string
}

// validateRecovery admits only this invocation's distinctly labelled synthetic
// source and a separate loopback recovery database. The recovery DSN is
// returned with the source schema selected, mirroring how the fixture opened
// the source schema on its own explicitly created destination container.
func validateRecovery(env syntheticRecoveryEnv, src, dst *url.URL, schema string) (string, error) {
	if !syntheticContainerID.MatchString(env.sourceID) || !syntheticContainerID.MatchString(env.recoveryID) || env.sourceID == env.recoveryID || !syntheticFixtureID.MatchString(env.fixture) {
		return "", fmt.Errorf("synthetic recovery identity unavailable")
	}
	nullHost, err := net.ResolveTCPAddr("tcp", src.Host)
	if err != nil || !nullHost.IP.IsLoopback() || nullHost.Port == 0 {
		return "", fmt.Errorf("synthetic recovery source is not a loopback database")
	}
	if dst.Scheme != "postgres" || dst.Host == src.Host || dst.Path != "/garden_test" || dst.User == nil || dst.User.Username() != "garden_test" {
		return "", fmt.Errorf("synthetic recovery destination invalid")
	}
	nullDst, err := net.ResolveTCPAddr("tcp", dst.Host)
	if err != nil || !nullDst.IP.IsLoopback() || nullDst.Port == 0 || nullDst.Port == nullHost.Port {
		return "", fmt.Errorf("synthetic recovery destination is not an independent loopback database")
	}
	if !syntheticSchema.MatchString(schema) {
		return "", fmt.Errorf("synthetic recovery schema invalid")
	}
	if provided, ok := dst.Query()["search_path"]; ok && (len(provided) != 1 || provided[0] != schema) {
		return "", fmt.Errorf("synthetic recovery schema mismatch")
	}
	query := dst.Query()
	query.Set("search_path", schema)
	dst.RawQuery = query.Encode()
	return dst.String(), nil
}

// verifyFixtureMembership requires the exact fixture label to list precisely
// this invocation's source and recovery containers, with nothing else.
func verifyFixtureMembership(ctx context.Context, fixture, sourceID, recoveryID string) error {
	listed, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ids, err := exec.CommandContext(listed, "docker", "ps", "-aq", "--no-trunc", "--filter", "label=garden.synthetic.fixture="+fixture).Output()
	if err != nil {
		return fmt.Errorf("synthetic recovery fixture listing unavailable: %w", err)
	}
	members := strings.Fields(string(ids))
	if len(members) != 2 || !((members[0] == sourceID && members[1] == recoveryID) || (members[0] == recoveryID && members[1] == sourceID)) {
		return fmt.Errorf("synthetic recovery fixture membership mismatch")
	}
	return nil
}

// Restore only this invocation's randomly labelled, disposable synthetic
// source container to its separately created, initially empty recovery server.
func recoverSynthetic(ctx context.Context, source *store.PostgresStore, sourceDSN string) (string, error) {
	sourceID := os.Getenv("GARDEN_SYNTHETIC_SOURCE_CONTAINER")
	recoveryID := os.Getenv("GARDEN_SYNTHETIC_RECOVERY_CONTAINER")
	fixture := os.Getenv("GARDEN_SYNTHETIC_FIXTURE")
	recoveryDSN := os.Getenv("GARDEN_SYNTHETIC_RECOVERY_DSN")
	src, err := url.Parse(sourceDSN)
	if err != nil {
		return "", err
	}
	dst, err := url.Parse(recoveryDSN)
	if err != nil {
		return "", err
	}
	schema := src.Query().Get("search_path")
	recoveredDSN, err := validateRecovery(syntheticRecoveryEnv{sourceID: sourceID, recoveryID: recoveryID, fixture: fixture}, src, dst, schema)
	if err != nil {
		return "", err
	}
	recovery, err := url.Parse(recoveredDSN)
	if err != nil {
		return "", err
	}
	if err = verifyFixtureMembership(ctx, fixture, sourceID, recoveryID); err != nil {
		return "", err
	}
	for _, item := range []struct{ id, role, port string }{{sourceID, "source", src.Port()}, {recoveryID, "recovery", recovery.Port()}} {
		format := `{{index .Config.Labels "garden.synthetic.fixture"}}|{{index .Config.Labels "garden.synthetic.role"}}`
		labels, err := exec.Command("docker", "inspect", "--format", format, item.id).Output()
		if err != nil || strings.TrimSpace(string(labels)) != fixture+"|"+item.role {
			return "", fmt.Errorf("synthetic recovery container identity mismatch")
		}
		port, err := exec.Command("docker", "port", item.id, "5432/tcp").Output()
		if err != nil || strings.TrimSpace(string(port)) != "127.0.0.1:"+item.port {
			return "", fmt.Errorf("synthetic recovery container port mismatch")
		}
	}
	recoveryDB, err := sql.Open("postgres", recoveredDSN)
	if err != nil {
		return "", err
	}
	defer recoveryDB.Close()
	var exists bool
	if err = recoveryDB.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)", schema).Scan(&exists); err != nil || exists {
		return "", fmt.Errorf("synthetic recovery schema is not empty")
	}
	sourcePosition, err := source.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil || sourcePosition == 0 {
		return "", fmt.Errorf("synthetic recovery source position unavailable")
	}
	dump, err := exec.Command("docker", "exec", sourceID, "pg_dump", "-U", "garden_test", "--no-owner", "--no-privileges", "--schema", schema, "garden_test").Output()
	if err != nil {
		return "", fmt.Errorf("synthetic dump failed: %w", err)
	}
	restore := exec.Command("docker", "exec", "-i", recoveryID, "psql", "-U", "garden_test", "-v", "ON_ERROR_STOP=1", "-d", "garden_test")
	restore.Stdin = bytes.NewReader(dump)
	if err := restore.Run(); err != nil {
		return "", fmt.Errorf("synthetic restore failed: %w", err)
	}
	recovered, err := store.NewPostgresStore(recoveredDSN)
	if err != nil {
		return "", err
	}
	defer recovered.Close()
	if err = recovered.VerifyProjections(ctx); err != nil {
		return "", fmt.Errorf("recovered projections: %w", err)
	}
	recoveredPosition, err := recovered.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil || sourcePosition != recoveredPosition {
		return "", fmt.Errorf("recovered history position mismatch")
	}
	sourceTx, err := source.OpenTx(ctx)
	if err != nil {
		return "", err
	}
	defer sourceTx.Rollback()
	recoveredTx, err := recovered.OpenTx(ctx)
	if err != nil {
		return "", err
	}
	defer recoveredTx.Rollback()
	for seq := int64(1); seq <= sourcePosition; seq++ {
		left, leftErr := sourceTx.GetOperation(ctx, seq)
		right, rightErr := recoveredTx.GetOperation(ctx, seq)
		leftJSON, _ := json.Marshal(left)
		rightJSON, _ := json.Marshal(right)
		if leftErr != nil || rightErr != nil || !bytes.Equal(leftJSON, rightJSON) {
			return "", fmt.Errorf("recovered operation mismatch at position %d", seq)
		}
	}
	return recoveredDSN, nil
}
