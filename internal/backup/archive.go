package backup

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ExtractSyntheticArchive extracts only a known synthetic backup layout into a
// new, private directory. It never follows archive symlinks or overwrites files.
// The caller must authenticate the archive independently before calling it.
func ExtractSyntheticArchive(input io.Reader, destination string) (map[string]string, error) {
	if input == nil {
		return nil, fmt.Errorf("archive unavailable")
	}
	if err := os.Mkdir(destination, 0700); err != nil {
		return nil, fmt.Errorf("recovery destination unavailable")
	}
	reader := tar.NewReader(input)
	seen := map[string]bool{}
	hashes := map[string]string{}
	var total int64
	for {
		h, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid recovery archive")
		}
		name := strings.TrimPrefix(h.Name, "./")
		if name == "" || name == "." {
			if h.Typeflag != tar.TypeDir {
				return nil, fmt.Errorf("invalid archive root")
			}
			continue
		}
		clean := path.Clean(name)
		if name != clean && name != clean+"/" || path.IsAbs(name) || clean == ".." || strings.HasPrefix(clean, "../") || seen[clean] {
			return nil, fmt.Errorf("unsafe or duplicate archive entry")
		}
		seen[clean] = true
		allowed := clean == "config" || strings.HasPrefix(clean, "config/") || clean == "migrations" || strings.HasPrefix(clean, "migrations/") || clean == "evidence" || strings.HasPrefix(clean, "evidence/") || clean == "ledger.dump" || clean == "external-references.txt"
		if !allowed {
			return nil, fmt.Errorf("unexpected archive entry")
		}
		target := filepath.Join(destination, filepath.FromSlash(clean))
		switch h.Typeflag {
		case tar.TypeDir:
			if err = os.MkdirAll(target, 0700); err != nil {
				return nil, err
			}
		case tar.TypeReg, tar.TypeRegA:
			if h.Size < 0 || h.Size > 1<<34 || total > (1<<34)-h.Size {
				return nil, fmt.Errorf("archive too large")
			}
			total += h.Size
			if err = os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				return nil, err
			}
			f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return nil, err
			}
			digest := sha256.New()
			n, copyErr := io.Copy(io.MultiWriter(f, digest), reader)
			if copyErr == nil {
				copyErr = f.Sync()
			}
			closeErr := f.Close()
			if copyErr != nil || closeErr != nil || n != h.Size {
				return nil, fmt.Errorf("incomplete archive entry")
			}
			hashes[clean] = hex.EncodeToString(digest.Sum(nil))
		default:
			return nil, fmt.Errorf("unsupported archive entry")
		}
	}
	for _, required := range []string{"ledger.dump", "external-references.txt", "config/owner-public", "config/password-foundation", "config/password-product", "config/password-reader", "config/password-admin", "config/password-decision", "config/active-revision", "config/service.crt", "config/service.key", "config/recovery.crt"} {
		if _, ok := hashes[required]; !ok {
			return nil, fmt.Errorf("required archive entry missing")
		}
	}
	return hashes, nil
}
