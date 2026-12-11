// Package materialblob holds opaque staged bytes; the Ledger alone controls
// their authoritative Material association and provenance.
package materialblob

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

const Limit = 8 << 20

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func checkRoot(root string) error {
	if !filepath.IsAbs(root) {
		return fmt.Errorf("material store unavailable")
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("material store unavailable")
	}
	return nil
}

// Stage stores opaque bytes under their SHA-256. Existing bytes are never
// replaced; an existing but corrupt entry is rejected.
func Stage(root string, input io.Reader) (string, int64, error) {
	if err := checkRoot(root); err != nil {
		return "", 0, err
	}
	tmp, err := os.CreateTemp(root, ".stage-")
	if err != nil {
		return "", 0, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, sum), io.LimitReader(input, Limit+1))
	if err != nil || n > Limit {
		return "", 0, fmt.Errorf("material exceeds limit or is unavailable")
	}
	if err = tmp.Sync(); err != nil {
		return "", 0, err
	}
	if err = tmp.Close(); err != nil {
		return "", 0, err
	}
	digest := hex.EncodeToString(sum.Sum(nil))
	target := filepath.Join(root, digest)
	if err = os.Link(tmp.Name(), target); err != nil {
		if !os.IsExist(err) {
			return "", 0, err
		}
		data, e := Read(root, digest)
		if e != nil || int64(len(data)) != n {
			return "", 0, fmt.Errorf("existing material corrupt")
		}
	}
	dir, err := os.Open(root)
	if err != nil {
		return "", 0, err
	}
	if err = dir.Sync(); err != nil {
		dir.Close()
		return "", 0, err
	}
	if err = dir.Close(); err != nil {
		return "", 0, err
	}
	return digest, n, nil
}

// Read verifies the content hash and rejects symlinks and non-regular files.
func Read(root, digest string) ([]byte, error) {
	if err := checkRoot(root); err != nil {
		return nil, err
	}
	if !digestPattern.MatchString(digest) {
		return nil, fmt.Errorf("invalid material digest")
	}
	path := filepath.Join(root, digest)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > Limit {
		return nil, fmt.Errorf("material unavailable")
	}
	data, err := os.ReadFile(path)
	if err != nil || int64(len(data)) != info.Size() {
		return nil, fmt.Errorf("material unavailable")
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != digest {
		return nil, fmt.Errorf("material integrity mismatch")
	}
	return data, nil
}
