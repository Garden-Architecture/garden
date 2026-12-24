package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
)

func TestAuthorityHistoryDistinguishesEmptyObservationFromDenial(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	principal := auth.Principal{Subject: "owner", Participant: "person:owner", Tenant: "garden", Issuer: "issuer", Audience: "garden", Scopes: []string{"people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, err := auth.SignEd25519(principal, private)
	if err != nil {
		t.Fatal(err)
	}
	var lookupErr error
	empty := make([]domain.Operation, 0)
	handler := AuthorityHistoryRead{
		Tenant:   "garden",
		Verifier: auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }},
		Lookup: func(_ context.Context, manager, node, link string) ([]domain.Operation, error) {
			if manager != "grant:manager" || node != "connection:development" || link != "link:connection:development" {
				t.Fatal("unexpected authority history lookup")
			}
			return empty, lookupErr
		},
	}
	request := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/administration/authority-history?"+query, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	query := "manager_grant=grant%3Amanager&node_id=connection%3Adevelopment&link_id=link%3Aconnection%3Adevelopment"
	rec := request(query)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("empty history: %d %s", rec.Code, rec.Body.String())
	}
	lookupErr = context.Canceled
	if rec = request(query); rec.Code != http.StatusForbidden {
		t.Fatalf("unavailable history accepted: %d", rec.Code)
	}
	lookupErr = nil
	if rec = request("manager_grant=grant%3Amanager&node_id=connection%3Adevelopment"); rec.Code != http.StatusBadRequest {
		t.Fatalf("incomplete query accepted: %d", rec.Code)
	}
}

func TestAuthorityHistoryRejectsNilLookupResult(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	principal := auth.Principal{Subject: "owner", Participant: "person:owner", Tenant: "garden", Issuer: "issuer", Audience: "garden", Scopes: []string{"people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, err := auth.SignEd25519(principal, private)
	if err != nil {
		t.Fatal(err)
	}
	handler := AuthorityHistoryRead{
		Tenant:   "garden",
		Verifier: auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }},
		Lookup: func(context.Context, string, string, string) ([]domain.Operation, error) {
			return nil, nil
		},
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/administration/authority-history?manager_grant=grant%3Amanager&node_id=connection%3Adevelopment&link_id=link%3Aconnection%3Adevelopment", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("nil history accepted: %d", rec.Code)
	}
}

func TestAuthorityHistoryResponseEncodesOperations(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	principal := auth.Principal{Subject: "owner", Participant: "person:owner", Tenant: "garden", Issuer: "issuer", Audience: "garden", Scopes: []string{"people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, err := auth.SignEd25519(principal, private)
	if err != nil {
		t.Fatal(err)
	}
	handler := AuthorityHistoryRead{
		Tenant:   "garden",
		Verifier: auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }},
		Lookup: func(context.Context, string, string, string) ([]domain.Operation, error) {
			return []domain.Operation{{ID: "op:one", Seq: 1}}, nil
		},
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/administration/authority-history?manager_grant=grant%3Amanager&node_id=connection%3Adevelopment&link_id=link%3Aconnection%3Adevelopment", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("history response: %d", rec.Code)
	}
	var operations []domain.Operation
	if json.Unmarshal(rec.Body.Bytes(), &operations) != nil || len(operations) != 1 || operations[0].ID != "op:one" {
		t.Fatalf("history response malformed: %s", rec.Body.String())
	}
}

func TestAuthorityHistoryAcceptsParticipantQueryOnly(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	principal := auth.Principal{Subject: "owner", Participant: "person:owner", Tenant: "garden", Issuer: "issuer", Audience: "garden", Scopes: []string{"people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, err := auth.SignEd25519(principal, private)
	if err != nil {
		t.Fatal(err)
	}
	var gotManager, gotNode, gotLink string
	handler := AuthorityHistoryRead{
		Tenant:   "garden",
		Verifier: auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }},
		Lookup: func(_ context.Context, manager, node, link string) ([]domain.Operation, error) {
			gotManager, gotNode, gotLink = manager, node, link
			return []domain.Operation{{ID: "op:participant", Seq: 3}}, nil
		},
	}
	request := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/administration/authority-history?"+query, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	rec := request("manager_grant=grant%3Amanager&node_id=software%3Areader")
	if rec.Code != http.StatusOK || gotManager != "grant:manager" || gotNode != "software:reader" || gotLink != "" {
		t.Fatalf("participant history: %d manager=%q node=%q link=%q", rec.Code, gotManager, gotNode, gotLink)
	}
	for _, query := range []string{
		"manager_grant=grant%3Amanager&node_id=software%3Areader&link_id=link%3Aconnection%3Aone",
		"manager_grant=grant%3Amanager&node_id=connection%3Aone",
		"manager_grant=grant%3Amanager&node_id=software%3Areader&extra=one",
	} {
		if rec = request(query); rec.Code != http.StatusBadRequest {
			t.Fatalf("malformed history query %q: %d", query, rec.Code)
		}
	}
}
