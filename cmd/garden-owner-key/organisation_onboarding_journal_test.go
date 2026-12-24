package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"garden.local/architecture/internal/governance"
)

func TestOrganisationJournalDoesNotResubmitUnknownOutcome(t *testing.T) {
	base, err := os.MkdirTemp("", "garden-onboarding-journal-test-")
	if err != nil {
		t.Fatal(err)
	}
	// Retain the unique synthetic fixture directory and its session state.
	dir := filepath.Join(base, ".garden-owner-named-candidate")
	if _, err = createKey(dir); err != nil {
		t.Fatal(err)
	}
	key, err := readKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	var submits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery == "mode=inspect" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"state":"unknown"}`))
			return
		}
		submits.Add(1)
		conn, _, e := w.(http.Hijacker).Hijack()
		if e == nil {
			_ = conn.Close()
		}
	}))
	defer server.Close()
	cert := filepath.Join(dir, "service.crt")
	if err = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(server.Certificate().Raw)
	pin := hex.EncodeToString(digest[:])
	now := time.Now().UTC().Truncate(time.Second)
	request := governance.OrganisationOnboarding{Version: "1", Tenant: "garden.named.candidate", PeopleLedger: "people", Owner: "person:owner", Target: "organisation", ManagerGrant: "grant:org-manager", RequestID: "0123456789abcdef0123456789abcdef", IssuedAt: now, RequestExpires: now.Add(time.Minute), ManagerExpires: now.Add(time.Hour)}
	raw, _ := json.Marshal(request)
	if _, _, err = ownerOrganisationOnboarding(context.Background(), dir, server.URL, cert, pin, bytes.NewReader(raw), key, now); err == nil {
		t.Fatal("lost response was not reported")
	}
	// A restarted service may listen on a different port but retain its pinned
	// identity. Recovery must inspect the original request, never dispatch it.
	restarted := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "mode=inspect" {
			submits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"state":"unknown"}`))
	}))
	restarted.TLS = &tls.Config{Certificates: server.TLS.Certificates}
	restarted.StartTLS()
	defer restarted.Close()
	state, op, err := ownerOrganisationOnboarding(context.Background(), dir, restarted.URL, cert, pin, bytes.NewReader(raw), key, now.Add(2*time.Minute))
	if err != nil || state != "unknown" || op != nil || submits.Load() != 1 {
		t.Fatalf("unknown outcome was resubmitted: state=%s submits=%d err=%v", state, submits.Load(), err)
	}
}

func TestOrganisationJournalDoesNotRedirectUndispatchedRequest(t *testing.T) {
	base, err := os.MkdirTemp("", "garden-onboarding-undispatched-test-")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, ".garden-owner-named-candidate")
	if _, err = createKey(dir); err != nil {
		t.Fatal(err)
	}
	key, err := readKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) })
	first := httptest.NewTLSServer(handler)
	defer first.Close()
	second := httptest.NewUnstartedServer(handler)
	second.TLS = &tls.Config{Certificates: first.TLS.Certificates}
	second.StartTLS()
	defer second.Close()
	cert := filepath.Join(dir, "service.crt")
	if err = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: first.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(first.Certificate().Raw)
	pin := hex.EncodeToString(digest[:])
	now := time.Now().UTC().Truncate(time.Second)
	request := governance.OrganisationOnboarding{Version: "1", Tenant: "garden.named.candidate", PeopleLedger: "people", Owner: "person:owner", Target: "organisation", ManagerGrant: "grant:org-manager", RequestID: "0123456789abcdef0123456789abcdef", IssuedAt: now, RequestExpires: now.Add(time.Minute), ManagerExpires: now.Add(time.Hour)}
	raw, _ := json.Marshal(request)
	signature, err := signOrganisationOnboarding(dir, bytes.NewReader(raw), now)
	if err != nil {
		t.Fatal(err)
	}
	journal, _ := json.Marshal(organisationJournal{Service: first.URL, Fingerprint: pin, Request: request, Signature: signature})
	if err = writeExclusive(filepath.Join(dir, "organisation-onboarding.v1.json"), journal); err != nil {
		t.Fatal(err)
	}
	if _, _, err = ownerOrganisationOnboarding(context.Background(), dir, second.URL, cert, pin, bytes.NewReader(raw), key, now); err == nil {
		t.Fatal("undispatched request redirected to another address")
	}
	if calls.Load() != 0 {
		t.Fatal("request was dispatched")
	}
	if _, err = os.Lstat(filepath.Join(dir, "organisation-onboarding.v1.json.attempted")); !os.IsNotExist(err) {
		t.Fatal("dispatch marker unexpectedly created")
	}
}
