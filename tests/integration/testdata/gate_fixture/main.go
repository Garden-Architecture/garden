// A disposable acceptance-test server, never an operational deployment.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/gardengate"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
)

func main() {
	open := func(key string) *store.PostgresStore {
		s, err := store.NewPostgresStore(os.Getenv(key))
		if err != nil {
			log.Fatal(err)
		}
		return s
	}
	people, decisions, product := open("FIXTURE_PEOPLE_DSN"), open("FIXTURE_DECISION_DSN"), open("FIXTURE_PRODUCT_DSN")
	key, err := base64.StdEncoding.DecodeString(os.Getenv("FIXTURE_PUBLIC_KEY"))
	if err != nil || len(key) != ed25519.PublicKeySize {
		log.Fatal("invalid fixture public key")
	}
	check := func(ctx context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(ctx, people, p, "product", at)
	}
	sources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: "product", Now: time.Now}
	approval := gardengate.Gate{Approvals: sources, Authority: sources, Now: time.Now}
	lifecycle := gardengate.LifecycleGate{Tenant: "tenant", Now: time.Now, Policy: gardengate.ProductLifecyclePolicy{People: people, Product: product, Tenant: "tenant", Purpose: "development", Approval: approval, CheckCredential: check}}
	effectGate := gardengate.PrincipalGate{Tenant: "tenant", Gate: approval, CheckCredential: check}
	service := kernel.NewServiceWithValidation(product, planner.NewPlanner(product, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), effectGate.Authorize, productledger.ValidateEffect)
	handler := api.Server{Verifier: auth.Verifier{PublicKey: ed25519.PublicKey(key), Issuer: "issuer", Audience: "garden", Now: time.Now}, Ledgers: map[string]api.Ledger{"product": {Service: service, Store: product, Tenant: "tenant"}}, Lifecycle: &lifecycle, PlanOutcome: true}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(listener.Addr().String())
	log.Fatal(http.Serve(listener, handler))
}
