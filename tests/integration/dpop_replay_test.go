package integration

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/store"
)

func TestPostgresDPoPReplayIsAtomicAndShared(t *testing.T) {
	_, dsn := database(t)
	first, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	replayA, replayB := store.NewDPoPReplayStore(first), store.NewDPoPReplayStore(second)
	now := time.Now().UTC().Truncate(time.Second)
	proofID := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	var wg sync.WaitGroup
	results := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(store *store.DPoPReplayStore) {
			defer wg.Done()
			results <- store.ClaimDPoPProof(context.Background(), proofID, now, now.Add(45*time.Second))
		}(replayA)
	}
	wg.Wait()
	close(results)
	accepted := 0
	for result := range results {
		if result == nil {
			accepted++
		}
	}
	if accepted != 1 {
		t.Fatalf("concurrent proof claims accepted %d times", accepted)
	}
	if err = replayB.ClaimDPoPProof(context.Background(), proofID, now, now.Add(45*time.Second)); !errors.Is(err, auth.ErrDPoPReplay) {
		t.Fatalf("independent store replay misclassified: %v", err)
	}
	afterExpiry := now.Add(46 * time.Second)
	if err = replayB.ClaimDPoPProof(context.Background(), proofID, afterExpiry, afterExpiry.Add(45*time.Second)); err != nil {
		t.Fatalf("expired replay row was not pruned safely: %v", err)
	}
}
