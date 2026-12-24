package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestShareOnlyPublishesScopedTokenToNamedAccount(t *testing.T) {
	root := t.TempDir()
	owner, shared := filepath.Join(root, "owner"), filepath.Join(root, "shared")
	if err := os.Mkdir(owner, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(shared, 0777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, os.ModeSticky|0777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(owner, "synthetic-participant-token"), []byte("fixture-token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(owner, "issuer.key"), []byte("private-fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	called := false
	path, err := shareToken(owner, shared, "participant", "synthetic-participant-token", func(path, recipient string) error {
		called = true
		if recipient != "participant" {
			t.Fatal("wrong account")
		}
		return nil
	})
	if err != nil || !called {
		t.Fatalf("share failed: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "fixture-token" {
		t.Fatal("incorrect shared content")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe token mode")
	}
	entries, err := os.ReadDir(shared)
	if err != nil || len(entries) != 1 {
		t.Fatal("unexpected shared files")
	}
	if _, err := shareToken(owner, shared, "garden-service", "synthetic-participant-token", func(string, string) error { return nil }); err == nil {
		t.Fatal("service account accepted as participant")
	}
	if _, err := shareToken(owner, shared, "bad name", "synthetic-participant-token", func(string, string) error { return nil }); err == nil {
		t.Fatal("invalid account accepted")
	}
	if _, err := shareToken(owner, shared, "participant", "../issuer.key", func(string, string) error { return nil }); err == nil {
		t.Fatal("issuer key path accepted")
	}
	if _, err := shareToken(owner, shared, "participant", "synthetic-participant-token", func(string, string) error { return fmt.Errorf("ACL unavailable") }); err == nil {
		t.Fatal("ACL failure accepted")
	}
	entries, err = os.ReadDir(shared)
	if err != nil || len(entries) != 1 {
		t.Fatal("failed share left an extra token")
	}
}

func TestShareRecoveryBindingExcludesPrivateKeys(t *testing.T) {
	root := t.TempDir()
	owner, shared := filepath.Join(root, "owner"), filepath.Join(root, "shared")
	if err := os.Mkdir(owner, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(shared, 0777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, os.ModeSticky|0777); err != nil {
		t.Fatal(err)
	}
	name := "synthetic-recovery-binding-0123456789abcdef01234567.json"
	if err := os.WriteFile(filepath.Join(owner, name), []byte(`{"credential_id":"synthetic"}`), 0600); err != nil {
		t.Fatal(err)
	}
	path, err := shareRecoveryBinding(owner, shared, "participant", name, func(_ string, recipient string) error {
		if recipient != "participant" {
			t.Fatal("wrong recipient")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != `{"credential_id":"synthetic"}` {
		t.Fatal("wrong binding data")
	}
	renewal := "architecture-binding-0123456789abcdef01234567.json"
	if err := os.WriteFile(filepath.Join(owner, renewal), []byte(`{"credential_id":"renewed"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := shareRecoveryBinding(owner, shared, "participant", renewal, func(string, string) error { return nil }); err != nil {
		t.Fatalf("renewal binding rejected: %v", err)
	}
	if _, err := shareRecoveryBinding(owner, shared, "participant", "architecture-binding-../../issuer.key.json", func(string, string) error { return nil }); err == nil {
		t.Fatal("unsafe renewal binding accepted")
	}
	if _, err = shareRecoveryBinding(owner, shared, "participant", "../issuer.key", func(string, string) error { return nil }); err == nil {
		t.Fatal("issuer key shared")
	}
	if _, err = shareRecoveryBinding(owner, shared, "participant", name, func(string, string) error { return fmt.Errorf("ACL unavailable") }); err == nil {
		t.Fatal("failed ACL accepted")
	}
	entries, err := os.ReadDir(shared)
	if err != nil || len(entries) != 2 {
		t.Fatal("failed share left an extra file")
	}
}
