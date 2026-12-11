package gardengate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
)

func TestEffectBoundaryFailsClosedForDeniedAndUnavailableConnections(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	principal := auth.Principal{Subject: "software", Participant: "software:one", Tenant: "tenant", Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.apply"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, err := auth.SignEd25519(principal, private)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := (auth.Verifier{PublicKey: public, Issuer: principal.Issuer, Audience: principal.Audience, Now: func() time.Time { return now }}).Authenticate(context.Background(), token, "ledger.apply")
	if err != nil {
		t.Fatal(err)
	}
	verified = WithConnection(verified, "connection:one", "development")
	for _, tc := range []struct {
		name    string
		failure error
		want    string
	}{
		{"explicit denial", governance.ErrConnectionDenied, "connection denied"},
		{"authority unavailable", errors.New("People unavailable"), "connection unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			standingCalls := 0
			gate := PrincipalGate{
				Tenant: principal.Tenant,
				Gate:   Gate{Now: func() time.Time { return now }},
				Standing: func(context.Context, kernel.ApplyRequest, domain.Plan) error {
					standingCalls++
					return nil
				},
				CheckConnection: func(context.Context, auth.Principal, string, string, time.Time) (int64, error) {
					return 0, tc.failure
				},
			}
			evidence := domain.AuthorizationEvidence{}
			request := kernel.ApplyRequest{ActorID: principal.Participant, ResolutionID: "standing:test", Authorization: &evidence}
			err := gate.Authorize(verified, request, domain.Plan{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("effect boundary error = %v, want %q", err, tc.want)
			}
			if standingCalls != 0 {
				t.Fatal("effect authority was evaluated after connection failure")
			}
			if evidence != (domain.AuthorizationEvidence{}) {
				t.Fatalf("connection failure recorded authorization evidence: %+v", evidence)
			}
		})
	}
}
