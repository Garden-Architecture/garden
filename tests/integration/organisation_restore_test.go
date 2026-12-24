package integration

import (
	"bytes"
	"context"
	"database/sql"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"

	"garden.local/architecture/internal/store"
	"github.com/google/uuid"
)

// This is a disposable, independent PostgreSQL restore exercise, not a
// procedure for restoring or continuing any live authority.
func verifyOrganisationRestore(t *testing.T, dsns ...string) {
	t.Helper()
	sourceID, targetID := os.Getenv("GARDEN_TEST_POSTGRES_CONTAINER"), os.Getenv("GARDEN_TEST_RESTORE_CONTAINER")
	targetURL, err := url.Parse(os.Getenv("GARDEN_TEST_RESTORE_DATABASE_URL"))
	if err != nil || sourceID == "" || targetID == "" || sourceID == targetID || targetURL.Hostname() != "127.0.0.1" || targetURL.Path != "/garden_test" || targetURL.User == nil || targetURL.User.Username() != "garden_test" || len(dsns) != 4 {
		t.Fatal("independent synthetic restore unavailable")
	}
	urls := make([]*url.URL, 0, len(dsns))
	for _, raw := range dsns {
		u, e := url.Parse(raw)
		if e != nil || u.Hostname() != "127.0.0.1" || u.Host == targetURL.Host || u.Path != "/garden_test" || u.User == nil || u.User.Username() != "garden_test" || !strings.HasPrefix(u.Query().Get("search_path"), "ga_test_") || len(u.Query().Get("search_path")) != len("ga_test_")+32 {
			t.Fatal("refusing non-synthetic source")
		}
		urls = append(urls, u)
	}
	target, err := sql.Open("postgres", targetURL.String())
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	dbName := "garden_org_restore_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err = target.Exec("CREATE DATABASE " + dbName); err != nil {
		t.Fatal(err)
	}
	// The database is retained until its explicitly disposable container stops.
	args := []string{"exec", sourceID, "pg_dump", "-U", "garden_test", "--no-owner", "--no-privileges"}
	for _, u := range urls {
		args = append(args, "--schema", u.Query().Get("search_path"))
	}
	args = append(args, "garden_test")
	dump := exec.Command("docker", args...)
	content, err := dump.Output()
	if err != nil {
		t.Fatalf("synthetic dump: %v", err)
	}
	restore := exec.Command("docker", "exec", "-i", targetID, "psql", "-U", "garden_test", "-v", "ON_ERROR_STOP=1", "-d", dbName)
	restore.Stdin = bytes.NewReader(content)
	if out, e := restore.CombinedOutput(); e != nil {
		t.Fatalf("synthetic restore: %v %s", e, out)
	}
	for i, source := range urls {
		restoredURL := *source
		restoredURL.Host = targetURL.Host
		restoredURL.Path = "/" + dbName
		original, e := store.NewPostgresStore(source.String())
		if e != nil {
			t.Fatal(e)
		}
		restored, e := store.NewPostgresStore(restoredURL.String())
		if e != nil {
			original.Close()
			t.Fatal(e)
		}
		var originalHead, restoredHead int64
		var originalHash, restoredHash string
		e = original.DB().QueryRow("SELECT COALESCE(max(seq),0), md5(COALESCE(string_agg(row_to_json(o)::text,'' ORDER BY seq),'')) FROM operations o").Scan(&originalHead, &originalHash)
		if e == nil {
			e = restored.DB().QueryRow("SELECT COALESCE(max(seq),0), md5(COALESCE(string_agg(row_to_json(o)::text,'' ORDER BY seq),'')) FROM operations o").Scan(&restoredHead, &restoredHash)
		}
		if e == nil {
			e = restored.VerifyProjections(context.Background())
		}
		if e != nil || originalHead != restoredHead || originalHash != restoredHash {
			original.Close()
			restored.Close()
			t.Fatalf("authority %d restore differs: %v", i, e)
		}
		if i == 2 {
			tx, txErr := restored.OpenTx(context.Background())
			if txErr == nil {
				_, txErr = tx.GetNode(context.Background(), "goal:a", 1)
				_ = tx.Rollback()
			}
			if txErr != nil {
				original.Close()
				restored.Close()
				t.Fatalf("restored Organisation history unavailable: %v", txErr)
			}
		}
		if i == 3 {
			tx, txErr := restored.OpenTx(context.Background())
			if txErr == nil {
				_, txErr = tx.GetNode(context.Background(), "contribution:a", 3)
				_ = tx.Rollback()
			}
			if txErr != nil {
				original.Close()
				restored.Close()
				t.Fatalf("restored Product relationship unavailable: %v", txErr)
			}
		}
		original.Close()
		restored.Close()
	}
}
