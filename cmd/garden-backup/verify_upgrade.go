package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"garden.local/architecture/internal/backup"
)

// verifyUpgradeBackup establishes only that a signed encrypted synthetic
// backup matches the present Ledger heads. It does not prove off-host storage.
func verifyUpgradeBackup(dir, id, recipientPath, signerPath string, expected []backup.LedgerHead) error {
	return verifyUpgradeBackupForTenant(dir, id, recipientPath, signerPath, expected, "garden.synthetic")
}

func verifyUpgradeBackupForTenant(dir, id, recipientPath, signerPath string, expected []backup.LedgerHead, tenant string) error {
	return verifyUpgradeBackupForTenantWithAvailability(dir, id, recipientPath, signerPath, expected, tenant, nil)
}

func verifyUpgradeBackupForTenantWithAvailability(dir, id, recipientPath, signerPath string, expected []backup.LedgerHead, tenant string, acceptedMissing *int) error {
	if !backupID.MatchString(id) || (len(expected) != 3 && len(expected) != 4) {
		return fmt.Errorf("invalid backup verification request")
	}
	for _, suffix := range []string{".json", ".cms"} {
		info, err := os.Lstat(filepath.Join(dir, id+suffix))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return fmt.Errorf("protected backup unavailable")
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, id+".json"))
	if err != nil || len(raw) > 65536 {
		return fmt.Errorf("backup manifest unavailable")
	}
	var signed backup.SignedManifest
	if err = json.Unmarshal(raw, &signed); err != nil {
		return fmt.Errorf("backup manifest invalid")
	}
	recipient, err := readCertificate(recipientPath)
	if err != nil {
		return err
	}
	signer, err := readCertificate(signerPath)
	if err != nil {
		return err
	}
	fp := sha256.Sum256(signer.Raw)
	cipher, err := os.Open(filepath.Join(dir, id+".cms"))
	if err != nil {
		return err
	}
	defer cipher.Close()
	if err = backup.VerifyForTenant(cipher, signed, recipient, signer, hex.EncodeToString(fp[:]), tenant); err != nil {
		return err
	}
	if signed.Manifest.MaterialAvailability != nil && signed.Manifest.MaterialAvailability.Missing > 0 {
		if acceptedMissing == nil || *acceptedMissing != signed.Manifest.MaterialAvailability.Missing {
			return fmt.Errorf("backup has unavailable Material bytes; explicit matching acknowledgement required")
		}
	} else if acceptedMissing != nil && *acceptedMissing != 0 {
		return fmt.Errorf("backup Material availability differs")
	}
	actual := map[string]int64{}
	for _, h := range signed.Manifest.Heads {
		actual[h.Ledger] = h.Position
	}
	if len(actual) != len(expected) {
		return fmt.Errorf("backup Ledger set does not match")
	}
	seen := map[string]bool{}
	for _, h := range expected {
		if seen[h.Ledger] {
			return fmt.Errorf("duplicate expected Ledger")
		}
		seen[h.Ledger] = true
		if value, ok := actual[h.Ledger]; !ok || value != h.Position {
			return fmt.Errorf("backup does not match current Ledger heads")
		}
	}
	return nil
}
