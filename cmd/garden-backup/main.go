// garden-backup seals a prepared synthetic archive under the service account.
// Snapshot consistency and restoration are separate responsibilities.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"garden.local/architecture/internal/backup"
	"garden.local/architecture/internal/localgarden"
	"garden.local/architecture/internal/materialblob"
	"garden.local/architecture/internal/store"
)

var backupID = regexp.MustCompile(`^backup-[0-9a-f]{24}$`)

func parseMaterialAvailability(data []byte, wanted int) (*backup.MaterialAvailability, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || len(fields) != 7 {
		return nil, fmt.Errorf("Material availability report invalid")
	}
	for _, name := range []string{"local_references", "available", "missing", "invalid_metadata", "unsafe_or_corrupt", "size_mismatch", "root_unavailable"} {
		if value, ok := fields[name]; !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, fmt.Errorf("Material availability report incomplete")
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var summary materialblob.HistorySummary
	if decoder.Decode(&summary) != nil || wanted < 0 || summary.LocalReferences < 0 || summary.Available < 0 || summary.Missing != wanted || summary.RootUnavailable || summary.InvalidMetadata != 0 || summary.UnsafeOrCorrupt != 0 || summary.SizeMismatch != 0 || summary.Available+summary.Missing != summary.LocalReferences {
		return nil, fmt.Errorf("Material availability report conflicts")
	}
	var trailing interface{}
	if decoder.Decode(&trailing) != io.EOF {
		return nil, fmt.Errorf("Material availability report invalid")
	}
	return &backup.MaterialAvailability{LocalReferences: summary.LocalReferences, Available: summary.Available, Missing: summary.Missing}, nil
}

func validateStagedArchive(state, source, id string, uid int) error {
	if !backupID.MatchString(id) {
		return fmt.Errorf("invalid backup identity")
	}
	suffix := strings.TrimPrefix(id, "backup-")
	stage := filepath.Join(state, "backup-stage-"+suffix)
	if source != filepath.Join(stage, "archive.tar") {
		return fmt.Errorf("invalid backup stage")
	}
	for _, path := range []string{state, stage, filepath.Join(stage, ".session-marker"), source} {
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("backup stage unavailable")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(stat.Uid) != uid {
			return fmt.Errorf("backup stage owner mismatch")
		}
		if path == state || path == stage {
			if !info.IsDir() || info.Mode().Perm() != 0700 {
				return fmt.Errorf("backup stage directory unsafe")
			}
		} else if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return fmt.Errorf("backup stage file unsafe")
		}
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil || resolved != path {
			return fmt.Errorf("backup stage path unsafe")
		}
	}
	marker, err := os.ReadFile(filepath.Join(stage, ".session-marker"))
	if err != nil || string(marker) != suffix+"\n" {
		return fmt.Errorf("backup stage marker mismatch")
	}
	return nil
}

func readCertificate(path string) (*x509.Certificate, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
		return nil, fmt.Errorf("certificate unavailable")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("certificate unavailable")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, fmt.Errorf("invalid certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func readSigner(path string) (ed25519.PrivateKey, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 65536 {
		return nil, fmt.Errorf("service signing key unavailable")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("service signing key unavailable")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return nil, fmt.Errorf("invalid service signing key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid service signing key")
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("invalid service signing key")
	}
	return key, nil
}

func seal(ctx context.Context, source, recipientPath, recipientDigest, signerPath, signerKeyPath, outputDir, id string, heads []backup.LedgerHead, now time.Time) error {
	return sealForTenant(ctx, source, recipientPath, recipientDigest, signerPath, signerKeyPath, outputDir, id, heads, now, "garden.synthetic")
}

func sealForTenant(ctx context.Context, source, recipientPath, recipientDigest, signerPath, signerKeyPath, outputDir, id string, heads []backup.LedgerHead, now time.Time, tenant string) error {
	return sealForTenantWithAvailability(ctx, source, recipientPath, recipientDigest, signerPath, signerKeyPath, outputDir, id, heads, now, tenant, nil)
}

func sealForTenantWithAvailability(ctx context.Context, source, recipientPath, recipientDigest, signerPath, signerKeyPath, outputDir, id string, heads []backup.LedgerHead, now time.Time, tenant string, availability *backup.MaterialAvailability) error {
	if !backupID.MatchString(id) {
		return fmt.Errorf("invalid backup identity")
	}
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() <= 0 || info.Size() > (1<<34)-65536 {
		return fmt.Errorf("synthetic archive unavailable or unsafe")
	}
	info, err = os.Lstat(outputDir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return fmt.Errorf("private backup directory unavailable")
	}
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	signer, err := readCertificate(signerPath)
	if err != nil {
		return err
	}
	private, err := readSigner(signerKeyPath)
	if err != nil {
		return err
	}
	cipherPath := filepath.Join(outputDir, id+".cms")
	cipher, err := os.OpenFile(cipherPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	recipient, err := backup.EncryptCMS(ctx, input, recipientPath, recipientDigest, cipher)
	if err != nil {
		cipher.Close()
		return err
	}
	if err = cipher.Sync(); err != nil {
		cipher.Close()
		return err
	}
	if err = cipher.Close(); err != nil {
		return err
	}
	read, err := os.Open(cipherPath)
	if err != nil {
		return err
	}
	signed, err := backup.SignForTenantWithAvailability(read, recipient, signer, private, now, heads, tenant, availability)
	read.Close()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		return err
	}
	manifest, err := os.OpenFile(filepath.Join(outputDir, id+".json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = manifest.Write(data); err != nil {
		manifest.Close()
		return err
	}
	if err = manifest.Sync(); err != nil {
		manifest.Close()
		return err
	}
	return manifest.Close()
}

func run() error {
	if !(((len(os.Args) == 8 || len(os.Args) == 9) && os.Args[1] == "seal") || ((len(os.Args) == 6 || len(os.Args) == 7) && os.Args[1] == "verify-upgrade") || (len(os.Args) == 2 && (os.Args[1] == "audit-materials" || os.Args[1] == "inspect-materials" || os.Args[1] == "audit-materials-allow-missing"))) {
		return fmt.Errorf("expected seal or verify-upgrade with synthetic backup and Ledger positions")
	}
	u, err := user.Lookup("garden-service")
	if err != nil {
		return fmt.Errorf("service account unavailable")
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || os.Getuid() != uid || os.Geteuid() != uid {
		return fmt.Errorf("run directly as garden-service")
	}
	state, tlsDir, database, tenant := filepath.Join(u.HomeDir, ".garden-operational-synthetic"), filepath.Join(u.HomeDir, ".garden-service-tls"), "garden_local_synthetic", "garden.synthetic"
	switch os.Getenv("GARDEN_LOCAL_PROFILE") {
	case "", "synthetic":
	case "architecture-local":
		state, tlsDir, database, tenant = filepath.Join(u.HomeDir, ".garden-operational-architecture"), filepath.Join(u.HomeDir, ".garden-architecture-service-tls"), "garden_architecture_local", "garden.architecture"
	default:
		name, ok := strings.CutPrefix(os.Getenv("GARDEN_LOCAL_PROFILE"), "named:")
		if !ok {
			return fmt.Errorf("unsupported local profile")
		}
		p, e := localgarden.Named(name)
		if e != nil {
			return fmt.Errorf("unsupported local profile")
		}
		state, tlsDir, database, tenant = filepath.Join(u.HomeDir, p.ServiceDirectory), filepath.Join(u.HomeDir, p.TLSDirectory), p.Database, p.Tenant
	}
	if (len(os.Args) == 9 || len(os.Args) == 7) && !strings.HasPrefix(tenant, "garden.named.") {
		return fmt.Errorf("Organisation backup requires a named profile")
	}
	if os.Args[1] == "audit-materials" || os.Args[1] == "inspect-materials" || os.Args[1] == "audit-materials-allow-missing" {
		raw := os.Getenv("GARDEN_SYNTHETIC_PRODUCT_DSN")
		if tenant == "garden.architecture" {
			raw = os.Getenv("GARDEN_ARCHITECTURE_PRODUCT_DSN")
		} else if strings.HasPrefix(tenant, "garden.named.") {
			raw = os.Getenv("GARDEN_NAMED_PRODUCT_DSN")
		}
		parsed, e := url.Parse(raw)
		if e != nil || parsed.Scheme != "postgres" || parsed.Hostname() != "127.0.0.1" || parsed.Port() == "" || parsed.Path != "/"+database || parsed.User == nil || parsed.User.Username() != "garden_foundation_writer" || parsed.Query().Get("sslmode") != "disable" || parsed.Query().Get("search_path") != "garden_product" {
			return fmt.Errorf("invalid synthetic Product database")
		}
		ledger, e := store.NewPostgresStore(raw)
		if e != nil {
			return fmt.Errorf("synthetic Product database unavailable")
		}
		defer ledger.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if os.Args[1] == "inspect-materials" || os.Args[1] == "audit-materials-allow-missing" {
			summary, e := materialblob.InspectHistory(ctx, ledger.DB(), filepath.Join(state, "evidence"))
			if e != nil {
				return fmt.Errorf("Material inspection unavailable")
			}
			if os.Args[1] == "audit-materials-allow-missing" {
				wanted, e := strconv.Atoi(os.Getenv("GARDEN_BACKUP_EXPECT_MISSING"))
				if !strings.HasPrefix(tenant, "garden.named.") || e != nil || wanted < 0 || summary.Missing != wanted || summary.RootUnavailable || summary.InvalidMetadata != 0 || summary.UnsafeOrCorrupt != 0 || summary.SizeMismatch != 0 || summary.Available+summary.Missing != summary.LocalReferences {
					return fmt.Errorf("Material availability differs or contains unsafe data")
				}
			}
			return json.NewEncoder(os.Stdout).Encode(summary)
		}
		count, e := materialblob.AuditHistory(ctx, ledger.DB(), filepath.Join(state, "evidence"))
		if e != nil {
			return fmt.Errorf("local Material verification failed")
		}
		fmt.Printf("Verified %d local Material history references.\n", count)
		return nil
	}
	if os.Args[1] == "verify-upgrade" {
		if tenant != "garden.synthetic" && !strings.HasPrefix(tenant, "garden.named.") {
			return fmt.Errorf("operational upgrade verification not supported")
		}
		names := []string{"people", "product", "decision"}
		if len(os.Args) == 7 {
			names = append(names, "organisation")
		}
		heads := make([]backup.LedgerHead, 0, len(names))
		for i, name := range names {
			position, e := strconv.ParseInt(os.Args[i+3], 10, 64)
			if e != nil || position < 0 {
				return fmt.Errorf("invalid Ledger position")
			}
			heads = append(heads, backup.LedgerHead{Ledger: name, Position: position})
		}
		var accepted *int
		if raw := os.Getenv("GARDEN_BACKUP_EXPECT_MISSING"); raw != "" {
			n, e := strconv.Atoi(raw)
			if e != nil || n < 0 {
				return fmt.Errorf("invalid Material availability approval")
			}
			accepted = &n
		}
		if err := verifyUpgradeBackupForTenantWithAvailability(filepath.Join(state, "backups"), os.Args[2], filepath.Join(state, "recovery.crt"), filepath.Join(tlsDir, "service.crt"), heads, tenant, accepted); err != nil {
			return err
		}
		fmt.Println("Signed synthetic backup matches current Ledger positions.")
		return nil
	}
	// The prepared archive must be a service-owned file in the synthetic state.
	if err := validateStagedArchive(state, os.Args[2], os.Args[4], uid); err != nil {
		return err
	}
	names := []string{"people", "product", "decision"}
	if len(os.Args) == 9 {
		names = append(names, "organisation")
	}
	heads := make([]backup.LedgerHead, 0, len(names))
	for i, name := range names {
		position, e := strconv.ParseInt(os.Args[i+5], 10, 64)
		if e != nil || position < 0 {
			return fmt.Errorf("invalid Ledger position")
		}
		heads = append(heads, backup.LedgerHead{Ledger: name, Position: position})
	}
	var availability *backup.MaterialAvailability
	report := filepath.Join(filepath.Dir(os.Args[2]), "material-availability.json")
	if info, e := os.Lstat(report); e == nil {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !strings.HasPrefix(tenant, "garden.named.") || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !ok || int(stat.Uid) != uid || info.Size() > 8192 {
			return fmt.Errorf("Material availability report unsafe")
		}
		data, e := os.ReadFile(report)
		if e != nil {
			return fmt.Errorf("Material availability report unavailable")
		}
		wanted, e := strconv.Atoi(os.Getenv("GARDEN_BACKUP_EXPECT_MISSING"))
		if e != nil {
			return fmt.Errorf("Material availability acknowledgement unavailable")
		}
		availability, e = parseMaterialAvailability(data, wanted)
		if e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return fmt.Errorf("Material availability report unavailable")
	}
	if err = sealForTenantWithAvailability(context.Background(), os.Args[2], filepath.Join(state, "recovery.crt"), os.Args[3], filepath.Join(tlsDir, "service.crt"), filepath.Join(tlsDir, "service.key"), filepath.Join(state, "backups"), os.Args[4], heads, time.Now(), tenant, availability); err != nil {
		return err
	}
	fmt.Println("Encrypted synthetic backup sealed:", os.Args[4])
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "garden-backup:", err)
		os.Exit(1)
	}
}
