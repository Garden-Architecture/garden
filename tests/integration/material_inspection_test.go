package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/materialblob"
)

func TestMaterialInspectionDistinguishesAvailability(t *testing.T) {
	db, _ := database(t)
	root, err := os.MkdirTemp("", "garden-material-inspection-")
	if err != nil {
		t.Fatal(err)
	}
	// Retain the uniquely named synthetic fixture.
	digest, _, err := materialblob.Stage(root, strings.NewReader("available"))
	if err != nil {
		t.Fatal(err)
	}
	missing := strings.Repeat("a", 64)
	corruptDigest := sha256.Sum256([]byte("expected"))
	corrupt := hex.EncodeToString(corruptDigest[:])
	if err = os.WriteFile(filepath.Join(root, corrupt), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	change := func(d, hash string, size int) domain.Change {
		return domain.Change{Kind: domain.ChangeCreateMaterial, Payload: map[string]interface{}{"content_ref": "garden-material://sha256/" + d, "hash": hash, "byte_size": size}}
	}
	changes := []domain.Change{
		change(digest, "sha256:"+digest, len("available")),
		change(missing, "sha256:"+missing, 1),
		change(digest, "incorrect", len("available")),
		change(corrupt, "sha256:"+corrupt, len("expected")),
		change(digest, "sha256:"+digest, 999),
	}
	raw, err := json.Marshal(changes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO operations(op_id,actor_id,capabilities,plan_id,plan_hash,class,changes_json) VALUES('op:fixture','fixture','[]','plan:fixture','hash:fixture',1,$1)`, raw); err != nil {
		t.Fatal(err)
	}
	summary, err := materialblob.InspectHistory(context.Background(), db, root)
	if err != nil {
		t.Fatal(err)
	}
	if summary.LocalReferences != 5 || summary.Available != 1 || summary.Missing != 1 || summary.InvalidMetadata != 1 || summary.UnsafeOrCorrupt != 1 || summary.SizeMismatch != 1 || summary.RootUnavailable {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if _, err = materialblob.AuditHistory(context.Background(), db, root); err == nil {
		t.Fatal("strict backup audit accepted unavailable history")
	}
}
