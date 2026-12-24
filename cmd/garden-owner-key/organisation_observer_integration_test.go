package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/foundation"
	"garden.local/architecture/internal/governance"
)

func TestOrganisationObserverEnrollmentRecoversLostResponse(t *testing.T) {
	people, product := onboardingStore(t), onboardingStore(t)
	base, err := os.MkdirTemp("", "garden-org-observer-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	// Keep this unique fixture; it contains synthetic keys only.
	dir := filepath.Join(base, ".garden-owner-named-candidate")
	if _, err = createKey(dir); err != nil {
		t.Fatal(err)
	}
	key, err := readKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	verifier := auth.Verifier{PublicKey: key.Public().(ed25519.PublicKey), Issuer: "local-garden-candidate-issuer", Audience: "garden-local-candidate", Now: clock}
	principal := auth.Principal{Subject: "owner:local", Participant: "person:owner", Tenant: "garden.named.candidate", Issuer: verifier.Issuer, Audience: verifier.Audience, Scopes: []string{"garden.genesis", "people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	token, err := auth.SignEd25519(principal, key)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := verifier.Authenticate(context.Background(), token, "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = foundation.EstablishLocalFoundation(ctx, people, product, principal.Tenant, principal.Participant, "grant:owner-manager", clock); err != nil {
		t.Fatal(err)
	}
	request := governance.OrganisationOnboarding{Version: "1", Tenant: principal.Tenant, PeopleLedger: "people", Owner: principal.Participant, Target: "organisation", ManagerGrant: "grant:organisation-owner", RequestID: "0123456789abcdef0123456789abcdef", IssuedAt: now, RequestExpires: now.Add(10 * time.Minute), ManagerExpires: now.Add(30 * 24 * time.Hour)}
	message, err := governance.OrganisationOnboardingMessage(request)
	if err != nil {
		t.Fatal(err)
	}
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(key, message))
	if _, err = governance.OnboardOrganisationManager(ctx, people, principal.Tenant, verifier.PublicKey, request, signature, clock); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	grantHandler := api.GrantAdmin{Tenant: principal.Tenant, Verifier: verifier, AllowOrganisation: true, Manage: func(c context.Context, manager, action string, g governance.Grant) (*domain.Operation, error) {
		return governance.ManageGrant(c, people, principal.Tenant, manager, action, g, clock)
	}}
	credentialHandler := api.CredentialAdmin{Tenant: principal.Tenant, Verifier: verifier, AllowOrganisation: true, Manage: func(c context.Context, manager, target, action string, v governance.Credential) (*domain.Operation, error) {
		return governance.ManageCredential(c, people, principal.Tenant, manager, target, action, v, clock)
	}}
	mux.Handle("/v1/administration/grants", grantHandler)
	mux.Handle("/v1/administration/credentials", credentialHandler)
	mux.Handle("/v1/administration/authority", api.AuthorityRead{Tenant: principal.Tenant, Verifier: verifier, Lookup: func(c context.Context, manager, id string) (*domain.Node, error) {
		p, ok := auth.FromContext(c)
		if !ok {
			return nil, os.ErrPermission
		}
		position, e := people.ResolveAsOf(c, domain.AsOf{})
		if e != nil {
			return nil, e
		}
		tx, e := people.OpenTx(c)
		if e != nil {
			return nil, e
		}
		defer tx.Rollback()
		n, e := tx.GetNode(c, id, position)
		if e != nil {
			return nil, e
		}
		target, _ := n.Meta["target_ledger"].(string)
		allowed, e := governance.CheckGrant(c, people, manager, p.Participant, "manage", target, now)
		if e != nil || !allowed {
			return nil, os.ErrPermission
		}
		return n, nil
	}})
	lost := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/administration/grants" && !lost {
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, r)
			if response.Code == http.StatusOK {
				lost = true
				conn, _, e := w.(http.Hijacker).Hijack()
				if e == nil {
					_ = conn.Close()
				}
				return
			}
			w.WriteHeader(response.Code)
			_, _ = w.Write(response.Body.Bytes())
			return
		}
		mux.ServeHTTP(w, r)
	}))
	defer server.Close()
	cert := filepath.Join(dir, "service.crt")
	if err = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(server.Certificate().Raw)
	pin := hex.EncodeToString(digest[:])
	participantPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	participant := base64.StdEncoding.EncodeToString(participantPublic)
	id := "0123456789abcdef01234567"
	if _, err = setupOrganisationObserver(context.Background(), dir, server.URL, cert, pin, participant, request.ManagerGrant, id, key, now); err == nil || !lost {
		t.Fatal("lost response not reported")
	}
	state, err := setupOrganisationObserver(context.Background(), dir, server.URL, cert, pin, participant, request.ManagerGrant, id, key, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Steps) != 3 || !state.Steps[0].Confirmed || !state.Steps[1].Confirmed || !state.Steps[2].Confirmed {
		t.Fatal("observer setup incomplete")
	}
	for i, target := range []string{"product", "organisation"} {
		ok, e := governance.CheckGrant(ctx, people, state.Steps[i].ID, "software:development-participant", "observe", target, now)
		if e != nil || !ok {
			t.Fatalf("%s observe denied: %v", target, e)
		}
		if ok, _ = governance.CheckGrant(ctx, people, state.Steps[i].ID, "software:development-participant", "execute", target, now); ok {
			t.Fatalf("%s observer can execute", target)
		}
	}
	observer := auth.Principal{CredentialID: state.CredentialID, Subject: "software:local-participant", Participant: "software:development-participant", Tenant: principal.Tenant, Issuer: principal.Issuer, Audience: principal.Audience, Scopes: []string{"ledger.read:organisation"}, IssuedAt: now.Unix(), ExpiresAt: state.Expires}
	if err = governance.CheckCredential(ctx, people, observer, "organisation", now); err != nil {
		t.Fatalf("Organisation credential denied: %v", err)
	}
	observer.Scopes = append(observer.Scopes, "ledger.apply")
	if err = governance.CheckCredential(ctx, people, observer, "organisation", now); err == nil {
		t.Fatal("read-only credential accepted apply scope")
	}
	plannerState, err := setupOrganisationParticipant(context.Background(), dir, server.URL, cert, pin, participant, request.ManagerGrant, "1123456789abcdef01234567", key, now, true, false)
	if err != nil {
		t.Fatal(err)
	}
	planner := auth.Principal{CredentialID: plannerState.CredentialID, Subject: "software:local-participant", Participant: "software:development-participant", Tenant: principal.Tenant, Issuer: principal.Issuer, Audience: principal.Audience, Scopes: []string{"ledger.read:organisation", "ledger.plan"}, IssuedAt: now.Unix(), ExpiresAt: plannerState.Expires}
	if err = governance.CheckCredential(ctx, people, planner, "organisation", now); err != nil {
		t.Fatalf("planning credential denied: %v", err)
	}
	planner.Scopes = append(planner.Scopes, "ledger.apply")
	if err = governance.CheckCredential(ctx, people, planner, "organisation", now); err == nil {
		t.Fatal("planning credential accepted apply scope")
	}
	executorState, err := setupOrganisationParticipant(context.Background(), dir, server.URL, cert, pin, participant, request.ManagerGrant, "2123456789abcdef01234567", key, now, false, true)
	if err != nil {
		t.Fatal(err)
	}
	executor := auth.Principal{CredentialID: executorState.CredentialID, Subject: "software:local-participant", Participant: "software:development-participant", Tenant: principal.Tenant, Issuer: principal.Issuer, Audience: principal.Audience, Scopes: []string{"ledger.read:organisation", "ledger.apply"}, IssuedAt: now.Unix(), ExpiresAt: executorState.Expires}
	if err = governance.CheckCredential(ctx, people, executor, "organisation", now); err != nil {
		t.Fatalf("execution credential denied: %v", err)
	}
	executor.Scopes = append(executor.Scopes, "ledger.plan")
	if err = governance.CheckCredential(ctx, people, executor, "organisation", now); err == nil {
		t.Fatal("execution credential accepted planning scope")
	}
}
