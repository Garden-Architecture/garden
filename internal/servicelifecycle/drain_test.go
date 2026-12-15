package servicelifecycle

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDrainStopsAdmissionAndWaitsForAdmittedRequest(t *testing.T) {
	entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	d := NewDrain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	go func() {
		defer close(finished)
		d.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/apply", nil))
	}()
	<-entered
	d.Begin()
	d.Begin()
	rejected := httptest.NewRecorder()
	d.ServeHTTP(rejected, httptest.NewRequest(http.MethodPost, "/apply", nil))
	if rejected.Code != http.StatusServiceUnavailable {
		t.Fatalf("admitted after drain: %d", rejected.Code)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if d.Wait(ctx) == nil {
		t.Fatal("reported complete while request remained active")
	}
	close(release)
	<-finished
	if err := d.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
}
func TestDrainWithoutRequestsCompletes(t *testing.T) {
	d := NewDrain(http.NotFoundHandler())
	d.Begin()
	if err := d.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
}
