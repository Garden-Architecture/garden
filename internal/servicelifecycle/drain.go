// Package servicelifecycle provides local, process-scoped request draining.
// It is not a Ledger-wide writer fence or an authority decision.
package servicelifecycle

import (
	"context"
	"net/http"
	"sync"
)

type Drain struct {
	next     http.Handler
	mu       sync.Mutex
	draining bool
	active   int
	done     chan struct{}
}

func NewDrain(next http.Handler) *Drain { return &Drain{next: next, done: make(chan struct{})} }
func (d *Drain) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	if d.draining {
		d.mu.Unlock()
		w.Header().Set("Retry-After", "1")
		http.Error(w, `{"error":"service draining; outcome of previous requests remains unknown"}`, http.StatusServiceUnavailable)
		return
	}
	d.active++
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.active--
		if d.draining && d.active == 0 {
			close(d.done)
		}
	}()
	d.next.ServeHTTP(w, r)
}

// Begin atomically closes admission and returns immediately. Existing handlers
// can finish, fail, or be interrupted; a drain is not a receipt for an effect.
func (d *Drain) Begin() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.draining {
		return
	}
	d.draining = true
	if d.active == 0 {
		close(d.done)
	}
}
func (d *Drain) Wait(ctx context.Context) error {
	select {
	case <-d.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
