// garden-recovery-extract prepares an owner-verified synthetic archive for a
// separate-server restore. It does not restore or modify any database.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"

	"garden.local/architecture/internal/backup"
)

var recoveryID = regexp.MustCompile(`^recovery-[0-9a-f]{24}$`)
var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func extract(source, expected, state, id string) error {
	if !recoveryID.MatchString(id) || !digestPattern.MatchString(expected) {
		return fmt.Errorf("invalid synthetic recovery identity or digest")
	}
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 1<<34 {
		return fmt.Errorf("recovery archive unavailable")
	}
	root, err := os.Lstat(state)
	if err != nil || !root.IsDir() || root.Mode().Perm() != 0700 {
		return fmt.Errorf("protected service state unavailable")
	}
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	temp, err := os.CreateTemp(state, "recovery-input-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(temp, hash), io.LimitReader(input, (1<<34)+1))
	if err != nil || n != info.Size() || n > 1<<34 || hex.EncodeToString(hash.Sum(nil)) != expected {
		return fmt.Errorf("recovery archive digest mismatch")
	}
	if _, err = temp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	destination := filepath.Join(state, id)
	hashes, err := backup.ExtractSyntheticArchive(temp, destination)
	if err != nil {
		return err
	}
	receipt, err := os.OpenFile(filepath.Join(destination, "inventory.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	encErr := json.NewEncoder(receipt).Encode(hashes)
	if encErr == nil {
		encErr = receipt.Sync()
	}
	closeErr := receipt.Close()
	if encErr != nil {
		return encErr
	}
	return closeErr
}
func run() error {
	if len(os.Args) != 4 {
		return fmt.Errorf("expected <owner-verified-archive> <sha256> <recovery-id>")
	}
	u, err := user.Lookup("garden-service")
	if err != nil {
		return fmt.Errorf("service account unavailable")
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid != os.Getuid() || uid != os.Geteuid() {
		return fmt.Errorf("run directly as garden-service")
	}
	state := ".garden-operational-synthetic"
	switch os.Getenv("GARDEN_LOCAL_PROFILE") {
	case "", "synthetic":
	case "architecture-local":
		state = ".garden-operational-architecture"
	default:
		return fmt.Errorf("unsupported recovery profile")
	}
	if err = extract(os.Args[1], os.Args[2], filepath.Join(u.HomeDir, state), os.Args[3]); err != nil {
		return err
	}
	fmt.Println("Synthetic recovery archive extracted into protected service state:", os.Args[3])
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "garden-recovery-extract:", err)
		os.Exit(1)
	}
}
