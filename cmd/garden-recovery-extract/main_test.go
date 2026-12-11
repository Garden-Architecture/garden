package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestExtractPinsOwnerDigestAndPreservesPriorRecovery(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, name := range []string{"ledger.dump", "external-references.txt", "config/owner-public", "config/password-foundation", "config/password-product", "config/password-reader", "config/password-admin", "config/password-decision", "config/active-revision", "config/service.crt", "config/service.key", "config/recovery.crt"} {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: 1}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "archive.tar")
	if err := os.WriteFile(source, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(b.Bytes()))
	id := "recovery-0123456789abcdef01234567"
	if err := extract(source, "0000000000000000000000000000000000000000000000000000000000000000", root, id); err == nil {
		t.Fatal("wrong digest accepted")
	}
	if _, err := os.Stat(filepath.Join(root, id)); !os.IsNotExist(err) {
		t.Fatal("digest failure created recovery target")
	}
	if err := extract(source, digest, root, id); err != nil {
		t.Fatal(err)
	}
	if err := extract(source, digest, root, id); err == nil {
		t.Fatal("recovery target overwritten")
	}
	if _, err := os.Stat(filepath.Join(root, id, "inventory.json")); err != nil {
		t.Fatal(err)
	}
}
