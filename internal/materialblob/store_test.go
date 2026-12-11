package materialblob

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStageAndVerify(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	digest, size, err := Stage(root, strings.NewReader("synthetic evidence"))
	if err != nil || size != 18 {
		t.Fatalf("stage: %d %v", size, err)
	}
	again, _, err := Stage(root, strings.NewReader("synthetic evidence"))
	if err != nil || again != digest {
		t.Fatalf("retry: %v", err)
	}
	data, err := Read(root, digest)
	if err != nil || string(data) != "synthetic evidence" {
		t.Fatalf("read: %v", err)
	}
	if err = os.WriteFile(filepath.Join(root, digest), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Read(root, digest); err == nil {
		t.Fatal("corrupt material accepted")
	}
	if _, _, err = Stage(root, strings.NewReader("synthetic evidence")); err == nil {
		t.Fatal("corrupt existing material replaced")
	}
	if _, _, err = Stage(root, bytes.NewReader(make([]byte, Limit+1))); err == nil {
		t.Fatal("oversized material accepted")
	}
	if _, err = Read(root, "../bad"); err == nil {
		t.Fatal("unsafe digest accepted")
	}
	if err = os.Remove(filepath.Join(root, digest)); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(filepath.Join(root, "other"), filepath.Join(root, digest)); err != nil {
		t.Fatal(err)
	}
	if _, err = Read(root, digest); err == nil {
		t.Fatal("symlinked material accepted")
	}
}
