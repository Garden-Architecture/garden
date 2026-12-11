package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"testing"
	"time"
)

func TestParticipantPublicKeyIsPinned(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(pub)
	digest := sha256.Sum256(pub)
	if got, err := pinnedParticipantKey([]byte(encoded+"\n"), fmt.Sprintf("%x", digest)); err != nil || got != encoded {
		t.Fatal("valid pinned public key rejected")
	}
	if _, err := pinnedParticipantKey([]byte(encoded), fmt.Sprintf("%064x", 0)); err == nil {
		t.Fatal("wrong public key pin accepted")
	}
	if _, err := pinnedParticipantKey([]byte("invalid"), fmt.Sprintf("%x", digest)); err == nil {
		t.Fatal("invalid public key accepted")
	}
}

func TestArchitectureParticipantValidityIsAtMostSevenDays(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 30, 0, 123456789, time.UTC)
	from, until := participantValidity("garden.architecture", now, 7)
	if !from.Equal(now.Add(-time.Minute)) || until.Sub(from) != 7*24*time.Hour || !until.After(now) {
		t.Fatalf("unexpected architecture interval: %s to %s", from, until)
	}
	otherFrom, otherUntil := participantValidity("garden.synthetic", now, 7)
	if !otherFrom.Equal(now.Add(-time.Minute)) || !otherUntil.Equal(now.Add(7*24*time.Hour)) {
		t.Fatalf("changed synthetic interval: %s to %s", otherFrom, otherUntil)
	}
}
