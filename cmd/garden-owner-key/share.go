package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
)

var accountName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)

// shareToken makes only the scoped synthetic participant token readable to the
// named local account. The issuer key, owner token and service credentials are
// never copied. Infrastructure administrators remain trusted.
func shareToken(ownerDir, sharedDir, recipient, tokenName string, grantACL func(string, string) error) (string, error) {
	if !accountName.MatchString(recipient) || recipient == "garden-owner" || recipient == "garden-service" || recipient == "root" || grantACL == nil {
		return "", fmt.Errorf("invalid participant account")
	}
	info, err := os.Lstat(sharedDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSticky == 0 {
		return "", fmt.Errorf("shared directory unavailable or unsafe")
	}
	if filepath.Base(tokenName) != tokenName || (tokenName != "synthetic-participant-token" && !regexp.MustCompile(`^synthetic-participant-token-[0-9a-f]{24}$`).MatchString(tokenName)) {
		return "", fmt.Errorf("invalid participant token identity")
	}
	path := filepath.Join(ownerDir, tokenName)
	info, err = os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return "", fmt.Errorf("participant token unavailable or unsafe")
	}
	token, err := os.ReadFile(path)
	if err != nil || len(token) == 0 || len(token) > 8192 {
		return "", fmt.Errorf("participant token unavailable")
	}
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		return "", err
	}
	destination := filepath.Join(sharedDir, "garden-synthetic-participant-"+hex.EncodeToString(random[:]))
	f, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	if _, err = f.Write(token); err != nil {
		f.Close()
		os.Remove(destination)
		return "", err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		os.Remove(destination)
		return "", err
	}
	if err = f.Close(); err != nil {
		os.Remove(destination)
		return "", err
	}
	if err = grantACL(destination, recipient); err != nil {
		os.Remove(destination)
		return "", fmt.Errorf("participant access could not be granted")
	}
	return destination, nil
}

func grantMacRead(path, recipient string) error {
	u, err := user.Lookup(recipient)
	if err != nil || u.Uid == "0" {
		return fmt.Errorf("participant account unavailable")
	}
	return exec.Command("/bin/chmod", "+a", recipient+" allow read", path).Run()
}

// shareRecoveryBinding exposes only non-secret participant binding metadata to
// the named local participant; it never copies owner or participant keys.
func shareRecoveryBinding(ownerDir, sharedDir, recipient, bindingName string, grantACL func(string, string) error) (string, error) {
	if !accountName.MatchString(recipient) || recipient == "garden-owner" || recipient == "garden-service" || recipient == "root" || grantACL == nil || !(bindingName == "synthetic-source-binding.json" || bindingName == "architecture-binding.json" || regexp.MustCompile(`^architecture-binding-[0-9a-f]{24}\.json$`).MatchString(bindingName) || regexp.MustCompile(`^organisation-binding-[0-9a-f]{24}\.json$`).MatchString(bindingName) || regexp.MustCompile(`^synthetic-recovery-binding-[0-9a-f]{24}\.json$`).MatchString(bindingName)) {
		return "", fmt.Errorf("invalid binding recipient")
	}
	info, err := os.Lstat(sharedDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSticky == 0 {
		return "", fmt.Errorf("shared directory unavailable")
	}
	source := filepath.Join(ownerDir, bindingName)
	info, err = os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 8192 {
		return "", fmt.Errorf("binding unavailable")
	}
	data, err := os.ReadFile(source)
	if err != nil {
		return "", err
	}
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		return "", err
	}
	destination := filepath.Join(sharedDir, "garden-synthetic-binding-"+hex.EncodeToString(random[:]))
	f, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		os.Remove(destination)
		return "", err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		os.Remove(destination)
		return "", err
	}
	if err = f.Close(); err != nil {
		os.Remove(destination)
		return "", err
	}
	if err = grantACL(destination, recipient); err != nil {
		os.Remove(destination)
		return "", fmt.Errorf("binding sharing failed")
	}
	return destination, nil
}
