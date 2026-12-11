package auth

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestChallengeSingleUseConcurrentExpiryAndRestart(t *testing.T) {
	now := time.Unix(1700000000, 0)
	c := NewChallenges(func() time.Time { return now })
	value, err := c.Issue()
	if err != nil {
		t.Fatal(err)
	}
	var accepted int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c.Consume(value) == nil {
				atomic.AddInt32(&accepted, 1)
			}
		}()
	}
	wg.Wait()
	if accepted != 1 {
		t.Fatalf("accepted %d replays", accepted)
	}
	value, err = c.Issue()
	if err != nil {
		t.Fatal(err)
	}
	if NewChallenges(func() time.Time { return now }).Consume(value) == nil {
		t.Fatal("old challenge survived restart")
	}
	now = now.Add(91 * time.Second)
	if c.Consume(value) == nil {
		t.Fatal("expired challenge accepted")
	}
}

func TestChallengeCapacityFailsClosedAndRecoversAfterExpiry(t *testing.T) {
	now := time.Unix(1700000000, 0)
	c := NewChallenges(func() time.Time { return now })
	for i := 0; i < 10000; i++ {
		if _, err := c.Issue(); err != nil {
			t.Fatalf("challenge %d: %v", i, err)
		}
	}
	if _, err := c.Issue(); err == nil {
		t.Fatal("challenge capacity exceeded")
	}
	now = now.Add(91 * time.Second)
	if _, err := c.Issue(); err != nil {
		t.Fatal("expired challenges not released")
	}
}
