package main

import (
	"context"
	"fmt"
	"time"

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/store"
)

const decisionLedgerID = "decision"

func validateDecisionObservation(enabled bool, ledgerID string, connectionRequired bool, authMode string, hasPublic bool) error {
	if enabled && (ledgerID != decisionLedgerID || !connectionRequired || (authMode != "oidc" && !hasPublic)) {
		return fmt.Errorf("Decision observation requires a Decision Ledger, authenticated participants and Trusted Connections")
	}
	return nil
}

func newDecisionObservation(verifier auth.RequestAuthenticator, people, decision *store.PostgresStore, tenant string, now func() time.Time, checkCredential func(context.Context, auth.Principal, time.Time) error) api.DecisionObservation {
	return api.DecisionObservation{
		Verifier: verifier, People: people, Decision: decision, Tenant: tenant, Now: now, CheckCredential: checkCredential,
		CheckConnection: func(ctx context.Context, principal auth.Principal, id, purpose string, at time.Time) error {
			if people == nil || people.DB() == nil {
				return fmt.Errorf("connection authority unavailable")
			}
			_, err := governance.CheckConnection(ctx, people, principal, id, decisionLedgerID, purpose, "read", at)
			return err
		},
		CheckDecisionAuthority: func(ctx context.Context, st *store.PostgresStore, tenant string) error {
			return ledgeridentity.RequireActiveBinding(ctx, st, tenant, decisionLedgerID)
		},
	}
}
