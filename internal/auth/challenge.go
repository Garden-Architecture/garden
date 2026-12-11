package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"sync"
	"time"
)

// Challenges are process-local and single-use. A restart discards all issued
// challenges, so an old proof fails closed on every fresh service instance.
type Challenges struct {
	mu      sync.Mutex
	entries map[[32]byte]time.Time
	now     func() time.Time
}

func NewChallenges(now func() time.Time) *Challenges {
	return &Challenges{entries: make(map[[32]byte]time.Time), now: now}
}
func (c *Challenges) Issue() (string, error) {
	if c == nil || c.now == nil {
		return "", fmt.Errorf("challenge unavailable")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	value := base64.RawURLEncoding.EncodeToString(raw[:])
	digest := sha256.Sum256([]byte(value))
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, until := range c.entries {
		if !now.Before(until) {
			delete(c.entries, id)
		}
	}
	if len(c.entries) >= 10000 {
		return "", fmt.Errorf("challenge capacity reached")
	}
	c.entries[digest] = now.Add(90 * time.Second)
	return value, nil
}
func (c *Challenges) Consume(value string) error {
	if c == nil || c.now == nil || len(value) != 43 {
		return fmt.Errorf("invalid challenge")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return fmt.Errorf("invalid challenge")
	}
	digest := sha256.Sum256([]byte(value))
	c.mu.Lock()
	defer c.mu.Unlock()
	until, ok := c.entries[digest]
	delete(c.entries, digest)
	if !ok || !c.now().Before(until) {
		return fmt.Errorf("challenge unavailable")
	}
	return nil
}
