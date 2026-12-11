package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// renewExpiredParticipant establishes a new bounded grant and credential only
// after the prior synthetic credential has expired. Prior state and tokens are
// retained. The new current-state switch is atomic and safe to retry.
func renewExpiredParticipant(ctx context.Context, dir, service, cert, fingerprint string, key ed25519.PrivateKey, now time.Time) (string, error) {
	const currentName = "synthetic-participant-setup.json"
	old, err := loadNamedSetup(dir, currentName)
	if err != nil || len(old.Steps) != 2 || old.CertificateFingerprint != fingerprint {
		return "", fmt.Errorf("existing participant state unavailable or conflicts")
	}
	if old.Expires > now.Unix() {
		// A completed retry is safe: recheck current authority before reporting it.
		return setupParticipant(ctx, dir, service, cert, fingerprint, key, now)
	}
	if err = reconcileSetup(ctx, dir, currentName, service, cert, key, now, &old); err != nil {
		return "", fmt.Errorf("expired authority could not be verified: %w", err)
	}
	digest := sha256.Sum256([]byte(old.CredentialID))
	suffix := hex.EncodeToString(digest[:12])
	nextName := "synthetic-participant-renewal-" + suffix + ".json"
	tokenName := "synthetic-participant-token-" + suffix
	grant, err := setupParticipantNamed(ctx, dir, service, cert, fingerprint, key, now, nextName, tokenName)
	if err != nil {
		return "", err
	}
	current, archive := filepath.Join(dir, currentName), filepath.Join(dir, "synthetic-participant-previous-"+suffix+".json")
	if err = os.Link(current, archive); os.IsExist(err) {
		info, e := os.Lstat(archive)
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 65536 {
			return "", fmt.Errorf("prior participant archive is unsafe")
		}
		before, e1 := os.ReadFile(current)
		saved, e2 := os.ReadFile(archive)
		if e1 != nil || e2 != nil || !bytes.Equal(before, saved) {
			return "", fmt.Errorf("prior participant archive conflicts")
		}
	} else if err != nil {
		return "", err
	}
	var random [12]byte
	if _, err = rand.Read(random[:]); err != nil {
		return "", err
	}
	pending := filepath.Join(dir, "participant-current-pending-"+hex.EncodeToString(random[:]))
	if err = os.Link(filepath.Join(dir, nextName), pending); err != nil {
		return "", err
	}
	if err = os.Rename(pending, current); err != nil {
		return "", err
	}
	return grant, nil
}
