package backup

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"garden.local/architecture/internal/materialblob"
)

func syntheticArchive(t *testing.T, extra *tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	names := []string{"ledger.dump", "external-references.txt", "config/owner-public", "config/password-foundation", "config/password-product", "config/password-reader", "config/password-admin", "config/password-decision", "config/active-revision", "config/service.crt", "config/service.key", "config/recovery.crt", "evidence/sample"}
	for _, name := range names {
		data := []byte("synthetic:" + name)
		if err := w.WriteHeader(&tar.Header{Name: "./" + name, Mode: 0600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	material := []byte("synthetic archived evidence")
	digest := sha256.Sum256(material)
	if err := w.WriteHeader(&tar.Header{Name: "./evidence/" + hex.EncodeToString(digest[:]), Mode: 0600, Size: int64(len(material))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(material); err != nil {
		t.Fatal(err)
	}
	if extra != nil {
		if err := w.WriteHeader(extra); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func TestExtractSyntheticArchive(t *testing.T) {
	root := t.TempDir()
	output := filepath.Join(root, "recovery")
	hashes, err := ExtractSyntheticArchive(bytes.NewReader(syntheticArchive(t, nil)), output)
	if err != nil {
		t.Fatal(err)
	}
	if hashes["ledger.dump"] == "" || hashes["evidence/sample"] == "" {
		t.Fatal("missing inventory")
	}
	digest := sha256.Sum256([]byte("synthetic archived evidence"))
	material, err := materialblob.Read(filepath.Join(output, "evidence"), hex.EncodeToString(digest[:]))
	if err != nil || string(material) != "synthetic archived evidence" {
		t.Fatalf("restored material: %v", err)
	}
	info, err := os.Stat(filepath.Join(output, "config/password-product"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("credential file not protected")
	}
	if _, err = ExtractSyntheticArchive(bytes.NewReader(syntheticArchive(t, nil)), output); err == nil {
		t.Fatal("overwrote recovery target")
	}
	for index, h := range []*tar.Header{{Name: "../escape", Mode: 0600}, {Name: "config/link", Typeflag: tar.TypeSymlink, Linkname: "/tmp"}, {Name: "ledger.dump", Mode: 0600}} {
		target := filepath.Join(root, "bad-"+strconv.Itoa(index))
		if _, err = ExtractSyntheticArchive(bytes.NewReader(syntheticArchive(t, h)), target); err == nil {
			t.Fatalf("unsafe entry accepted: %#v", h)
		}
	}
}
