// garden-ledger runs one local experimental Ledger boundary. It requires
// separately provisioned authority Ledgers and does not bootstrap authority.
package main

import (
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/gardengate"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/history"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/organisationledger"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/servicelifecycle"
	"garden.local/architecture/internal/store"
)

func run() error {
	profile := os.Getenv("GARDEN_OPERATIONAL_PROFILE")
	authMode := os.Getenv("GARDEN_AUTH_MODE")
	if authMode == "" {
		authMode = "legacy"
	}
	rawKey, rawPublic := os.Getenv("GARDEN_AUTH_KEY_BASE64"), os.Getenv("GARDEN_AUTH_ED25519_PUBLIC_BASE64")
	containerBinding := os.Getenv("GARDEN_CONTAINER_BIND")
	if err := validateOperationalProfile(profile, authMode, rawKey, rawPublic, containerBinding); err != nil {
		return err
	}
	dpopRequired, err := binaryEnv("GARDEN_DPOP_REQUIRED")
	if err != nil {
		return err
	}
	nonceRequired, err := binaryEnv("GARDEN_DPOP_NONCE_REQUIRED")
	if err != nil {
		return err
	}
	connectionRequired, err := binaryEnv("GARDEN_CONNECTION_REQUIRED")
	if err != nil {
		return err
	}
	productObservation, err := binaryEnv("GARDEN_PRODUCT_OBSERVATION")
	if err != nil {
		return err
	}
	organisationObservation, err := binaryEnv("GARDEN_ORGANISATION_OBSERVATION")
	if err != nil {
		return err
	}
	decisionObservation, err := binaryEnv("GARDEN_DECISION_OBSERVATION")
	if err != nil {
		return err
	}
	decisionObservationAdmin, err := binaryEnv("GARDEN_DECISION_OBSERVATION_ADMIN")
	if err != nil {
		return err
	}
	authPolicyID := os.Getenv("GARDEN_AUTH_POLICY_ID")
	if (dpopRequired || nonceRequired) && authMode != "oidc" {
		return fmt.Errorf("DPoP requires OIDC authentication")
	}
	if nonceRequired && !dpopRequired {
		return fmt.Errorf("DPoP nonces require DPoP")
	}
	required := func(name string) (string, error) {
		v := os.Getenv(name)
		if v == "" {
			return "", fmt.Errorf("missing %s", name)
		}
		return v, nil
	}
	targetDSN, err := required("GARDEN_TARGET_DSN")
	if err != nil {
		return err
	}
	peopleDSN, err := required("GARDEN_PEOPLE_DSN")
	if err != nil {
		return err
	}
	decisionDSN, err := required("GARDEN_DECISION_DSN")
	if err != nil {
		return err
	}
	tenant, err := required("GARDEN_TENANT")
	if err != nil {
		return err
	}
	ledgerID, err := required("GARDEN_LEDGER_ID")
	if err != nil {
		return err
	}
	issuer, err := required("GARDEN_ISSUER")
	if err != nil {
		return err
	}
	audience, err := required("GARDEN_AUDIENCE")
	if err != nil {
		return err
	}
	var key []byte
	var public ed25519.PublicKey
	if rawKey != "" {
		key, err = base64.StdEncoding.DecodeString(rawKey)
		if err != nil || len(key) < 32 {
			return fmt.Errorf("invalid authentication key")
		}
	}
	if rawPublic != "" {
		decoded, e := base64.StdEncoding.DecodeString(rawPublic)
		if e != nil || len(decoded) != ed25519.PublicKeySize {
			return fmt.Errorf("invalid public verification key")
		}
		public = ed25519.PublicKey(decoded)
	}
	if authMode == "legacy" && (rawKey == "") == (rawPublic == "") {
		return fmt.Errorf("configure exactly one authentication verifier")
	}
	if authPolicyID != "" && !((authMode == "oidc" && !dpopRequired) || (authMode == "legacy" && rawPublic != "")) {
		return fmt.Errorf("governed authentication policy requires OIDC without DPoP or legacy public-key verification")
	}

	address := os.Getenv("GARDEN_BIND")
	if address == "" {
		address = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(address)
	containerBind := containerBinding == "synthetic-loopback-published"
	if err != nil || (host != "127.0.0.1" && !(containerBind && host == "0.0.0.0")) {
		return fmt.Errorf("only loopback or explicitly isolated container binding is supported")
	}
	certPath, keyPath := os.Getenv("GARDEN_TLS_CERT_FILE"), os.Getenv("GARDEN_TLS_KEY_FILE")
	if err := validateHostedSecurity(profile, dpopRequired, nonceRequired, connectionRequired, issuer, certPath, keyPath); err != nil {
		return err
	}
	var tlsConfig *tls.Config
	if (certPath == "") != (keyPath == "") {
		return fmt.Errorf("both TLS certificate and key are required")
	}
	if certPath != "" {
		certificate, e := tls.LoadX509KeyPair(certPath, keyPath)
		if e != nil {
			return fmt.Errorf("TLS identity unavailable")
		}
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}
	}
	if os.Getenv("GARDEN_ADMIN_PEOPLE_DSN") != "" && tlsConfig == nil {
		return fmt.Errorf("credential administration requires TLS")
	}
	if os.Getenv("GARDEN_ADMIN_DECISION_DSN") != "" && os.Getenv("GARDEN_ADMIN_PEOPLE_DSN") == "" {
		return fmt.Errorf("Decision administration requires People administration")
	}
	if decisionObservationAdmin && os.Getenv("GARDEN_ADMIN_PEOPLE_DSN") == "" {
		return fmt.Errorf("Decision observation administration requires the People administration boundary")
	}
	target, err := store.NewPostgresStore(targetDSN)
	if err != nil {
		return fmt.Errorf("target Ledger unavailable")
	}
	defer target.Close()
	people, err := store.NewPostgresStore(peopleDSN)
	if err != nil {
		return fmt.Errorf("People Ledger unavailable")
	}
	defer people.Close()
	decisions, err := store.NewPostgresStore(decisionDSN)
	if err != nil {
		return fmt.Errorf("Decision Ledger unavailable")
	}
	defer decisions.Close()
	sources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: ledgerID, Now: time.Now}
	gate := gardengate.PrincipalGate{Tenant: tenant, Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: time.Now}}
	checkCredential := func(ctx context.Context, p auth.Principal, at time.Time) error {
		if err := governance.CheckCredential(ctx, people, p, ledgerID, at); err != nil {
			return err
		}
		if authPolicyID == "" {
			return nil
		}
		if p.Issuer != issuer {
			return fmt.Errorf("authentication policy context unavailable")
		}
		policy, err := governance.ResolveAuthenticationPolicy(ctx, people, tenant, ledgerID, issuer, authPolicyID, at)
		if err != nil {
			return err
		}
		switch p.AuthKind {
		case auth.AuthKindParticipantKey:
			if p.AuthPolicy != authPolicyID || p.AuthAlgorithm == "" {
				return fmt.Errorf("authentication policy context unavailable")
			}
			return policy.CheckParticipantAlgorithm(p.AuthAlgorithm, at)
		case auth.AuthKindOIDC:
			if p.AuthPolicy != authPolicyID || p.AuthAlgorithm == "" {
				return fmt.Errorf("authentication policy context unavailable")
			}
			if err := policy.CheckTokenAlgorithm(p.AuthAlgorithm, at); err != nil {
				return err
			}
			if dpopRequired {
				if p.AuthProofAlgorithm == "" {
					return fmt.Errorf("authentication proof policy context unavailable")
				}
				return policy.CheckProofAlgorithm(p.AuthProofAlgorithm, at)
			}
			return nil
		case auth.AuthKindIssuer:
			if p.AuthAlgorithm == "" {
				return fmt.Errorf("authentication policy context unavailable")
			}
			return policy.CheckTokenAlgorithm(p.AuthAlgorithm, at)
		default:
			return fmt.Errorf("authentication policy context unavailable")
		}
	}
	if authMode == "oidc" || len(public) > 0 {
		gate.CheckCredential = checkCredential
	}
	if connectionRequired {
		gate.CheckConnection = func(ctx context.Context, p auth.Principal, id, purpose string, at time.Time) (int64, error) {
			return governance.CheckConnection(ctx, people, p, id, ledgerID, purpose, "apply", at)
		}
	}
	var svc kernel.Service
	if ledgerID == "product" {
		gate.Standing = productledger.StandingAuthorizer(people, target, time.Now)
		if err := ledgeridentity.Require(context.Background(), target, ledgeridentity.Identity{Tenant: tenant, Ledger: ledgerID, Validator: productledger.ValidatorID}); err != nil {
			return err
		}
		if err := ledgeridentity.RequireActiveValidator(context.Background(), target, productledger.ValidatorID, productledger.LegacyVersionValidatorID, productledger.VersionValidatorID, productledger.SelectedVersionValidatorID, productledger.ContributionValidatorID); err != nil {
			return err
		}
		svc = kernel.NewServiceWithValidators(target, planner.NewPlanner(target, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize, map[string]kernel.ValidateEffect{productledger.ValidatorID: productledger.ValidateEffect, productledger.LegacyVersionValidatorID: productledger.ValidateLegacyVersionedEffect, productledger.VersionValidatorID: productledger.ValidateVersionedEffect, productledger.SelectedVersionValidatorID: productledger.ValidateSelectedVersionEffect, productledger.ContributionValidatorID: productledger.ContributionValidator(tenant)})
	} else if ledgerID == "organisation" {
		// Organisation is a separate authority: fail closed unless this store
		// was explicitly established with the matching durable domain binding.
		if err := ledgeridentity.Require(context.Background(), target, ledgeridentity.Identity{Tenant: tenant, Ledger: ledgerID, Validator: organisationledger.ValidatorID}); err != nil {
			return err
		}
		if err := ledgeridentity.RequireActiveValidator(context.Background(), target, organisationledger.ValidatorID); err != nil {
			return err
		}
		svc = kernel.NewServiceWithValidators(target, planner.NewPlanner(target, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize, map[string]kernel.ValidateEffect{organisationledger.ValidatorID: organisationledger.Validator(tenant)})
	} else {
		svc = kernel.NewService(target, planner.NewPlanner(target, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize)
	}
	var challenges *auth.Challenges
	var apiAuthenticator auth.RequestAuthenticator
	switch authMode {
	case "legacy":
		challenges = auth.NewChallenges(time.Now)
		legacy := auth.Verifier{Key: key, PublicKey: public, Issuer: issuer, Audience: audience, Now: time.Now, ParticipantChallenges: challenges}
		if len(public) > 0 {
			legacy.CheckCredential = checkCredential
			legacy.ParticipantKey = func(ctx context.Context, p auth.Principal, at time.Time) (auth.ParticipantKey, error) {
				return governance.ResolveParticipantKey(ctx, people, p, ledgerID, at)
			}
			if authPolicyID != "" {
				legacy.ParticipantPolicy = func(ctx context.Context, p auth.Principal, at time.Time) (auth.AlgorithmPolicy, error) {
					return governance.ResolveAuthenticationPolicy(ctx, people, tenant, ledgerID, issuer, authPolicyID, at)
				}
			}
		}
		apiAuthenticator = legacy
	case "oidc":
		discoveryContext, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		resolveIdentity := func(ctx context.Context, tokenIssuer, subject string, at time.Time) (auth.ExternalIdentity, error) {
			return governance.ResolveIdentityBinding(ctx, people, tenant, tokenIssuer, subject, ledgerID, at)
		}
		var oidcAuthenticator *auth.OIDCAccessTokenAuthenticator
		var e error
		if dpopRequired {
			var nonces auth.DPoPNonceSource
			if nonceRequired {
				secret := make([]byte, 32)
				if _, e = cryptorand.Read(secret); e != nil {
					cancel()
					return fmt.Errorf("DPoP nonce source unavailable")
				}
				nonces, e = auth.NewHMACDPoPNonceSource(secret, 2*time.Minute)
				if e != nil {
					cancel()
					return fmt.Errorf("DPoP nonce source unavailable")
				}
			}
			oidcAuthenticator, e = auth.NewDPoPAccessTokenAuthenticator(discoveryContext, issuer, audience, resolveIdentity, store.NewDPoPReplayStore(target), nonces, time.Now)
		} else if authPolicyID != "" {
			oidcAuthenticator, e = auth.NewPolicyOIDCAccessTokenAuthenticator(discoveryContext, issuer, audience, resolveIdentity, func(ctx context.Context, tokenIssuer string, at time.Time) (auth.AlgorithmPolicy, error) {
				return governance.ResolveAuthenticationPolicy(ctx, people, tenant, ledgerID, tokenIssuer, authPolicyID, at)
			}, time.Now)
		} else {
			oidcAuthenticator, e = auth.NewOIDCAccessTokenAuthenticator(discoveryContext, issuer, audience, resolveIdentity, time.Now)
		}
		cancel()
		if e != nil {
			return fmt.Errorf("OIDC authentication unavailable")
		}
		apiAuthenticator = oidcAuthenticator
	}
	baseMux := http.NewServeMux()
	if challenges != nil {
		baseMux.Handle("/v1/auth/participant-challenge", api.ParticipantChallenge{Challenges: challenges})
	}
	ledgerAPI := api.Server{Verifier: apiAuthenticator, Ledgers: map[string]api.Ledger{ledgerID: {Service: svc, Store: target, Tenant: tenant}}, MaterialRoot: os.Getenv("GARDEN_MATERIAL_DIR")}
	contextDiscovery, err := binaryEnv("GARDEN_CONTEXT_DISCOVERY")
	if err != nil {
		return err
	}
	if contextDiscovery {
		if ledgerID != "product" && ledgerID != "organisation" {
			return fmt.Errorf("context discovery requires Product or Organisation Ledger")
		}
		ledgerAPI.ContextHistory = &history.ContextService{Tenant: tenant, Ledger: ledgerID, Store: target, Authorize: func(ctx context.Context, p auth.Principal, authority, purpose, root, selector string) (bool, error) {
			if purpose != "organisation-navigation" {
				return false, nil
			}
			if ledgerID == "product" && root != "catalog:product" && root != "catalog:product-contribution" {
				return false, nil
			}
			if ledgerID == "organisation" && root != "catalog:organisation-goal" && root != "catalog:relationship" {
				return false, nil
			}
			// Observe grants here are Ledger-wide: this is not record-level disclosure.
			return governance.CheckGrant(ctx, people, authority, p.Participant, "observe", ledgerID, time.Now())
		}}
	}
	if connectionRequired {
		ledgerAPI.CheckConnection = func(ctx context.Context, p auth.Principal, id, target, purpose, action string) error {
			_, err := governance.CheckConnection(ctx, people, p, id, target, purpose, action, time.Now())
			return err
		}
	}
	if err := validateProductObservation(productObservation, ledgerID, connectionRequired, authMode, len(public) > 0); err != nil {
		return err
	}
	if productObservation {
		observation := api.ProductObservation{
			Verifier: apiAuthenticator, People: people, Product: target, Tenant: tenant, Now: time.Now, CheckCredential: checkCredential,
			CheckConnection: func(ctx context.Context, p auth.Principal, id, purpose string, at time.Time) error {
				_, err := governance.CheckConnection(ctx, people, p, id, "product", purpose, "read", at)
				return err
			},
			CheckProductAuthority: func(ctx context.Context, st *store.PostgresStore, tenant string) error {
				if err := ledgeridentity.Require(ctx, st, ledgeridentity.Identity{Tenant: tenant, Ledger: "product", Validator: productledger.ValidatorID}); err != nil {
					return err
				}
				return ledgeridentity.RequireActiveValidator(ctx, st, productledger.ValidatorID, productledger.LegacyVersionValidatorID, productledger.VersionValidatorID, productledger.SelectedVersionValidatorID, productledger.ContributionValidatorID)
			},
		}
		baseMux.Handle("/v1/product-observation", observation)
		materialObservation := api.ProductScopedResourceObservation{Verifier: observation.Verifier, People: observation.People, Product: observation.Product, Tenant: observation.Tenant, MaterialRoot: os.Getenv("GARDEN_MATERIAL_DIR"), Now: observation.Now, CheckCredential: observation.CheckCredential, CheckConnection: observation.CheckConnection, CheckProductAuthority: observation.CheckProductAuthority}
		baseMux.Handle("/v1/product-material-observation", materialObservation)
		baseMux.Handle("/v1/product-material-content-observation", materialObservation)
		baseMux.Handle("/v1/product-contribution-observation", materialObservation)
	}
	if organisationObservation {
		if ledgerID != "organisation" || !connectionRequired || (authMode != "oidc" && len(public) == 0) {
			return fmt.Errorf("Organisation observation requires an Organisation Ledger, authenticated participants and Trusted Connections")
		}
		baseMux.Handle("/v1/organisation-observation", api.OrganisationObservation{
			Verifier: apiAuthenticator, People: people, Organisation: target, Tenant: tenant, Now: time.Now, CheckCredential: checkCredential,
			CheckConnection: func(ctx context.Context, p auth.Principal, id, purpose string, at time.Time) error {
				_, err := governance.CheckConnection(ctx, people, p, id, "organisation", purpose, "read", at)
				return err
			},
			CheckOrganisationAuthority: func(ctx context.Context, st *store.PostgresStore, tenant string) error {
				if err := ledgeridentity.Require(ctx, st, ledgeridentity.Identity{Tenant: tenant, Ledger: "organisation", Validator: organisationledger.ValidatorID}); err != nil {
					return err
				}
				return ledgeridentity.RequireActiveValidator(ctx, st, organisationledger.ValidatorID)
			},
		})
	}
	if err := validateDecisionObservation(decisionObservation, ledgerID, connectionRequired, authMode, len(public) > 0); err != nil {
		return err
	}
	if decisionObservation {
		baseMux.Handle("/v1/decision-observation", newDecisionObservation(apiAuthenticator, people, target, tenant, time.Now, checkCredential))
	}
	baseMux.Handle("/", ledgerAPI)
	var handler http.Handler = baseMux
	renewalEnabled, err := binaryEnv("GARDEN_SCOPED_CREDENTIAL_RENEWAL")
	if err != nil {
		return err
	}
	if renewalEnabled && os.Getenv("GARDEN_ADMIN_PEOPLE_DSN") == "" {
		return fmt.Errorf("scoped renewal requires the People administration boundary")
	}
	if adminDSN := os.Getenv("GARDEN_ADMIN_PEOPLE_DSN"); adminDSN != "" {
		if profile != "local-owner" || ledgerID != "product" || len(public) == 0 {
			return fmt.Errorf("credential administration requires the local owner Product profile")
		}
		adminStore, e := store.NewPostgresStore(adminDSN)
		if e != nil {
			return fmt.Errorf("credential authority unavailable")
		}
		defer adminStore.Close()
		adminVerifier := auth.Verifier{PublicKey: public, Issuer: issuer, Audience: audience, Now: time.Now}
		onboardingEnabled, e := binaryEnv("GARDEN_ORGANISATION_ONBOARDING")
		if e != nil {
			return e
		}
		organisationAdmin, e := binaryEnv("GARDEN_ORGANISATION_ADMIN")
		if e != nil {
			return e
		}
		if onboardingEnabled && !organisationAdmin {
			return fmt.Errorf("Organisation onboarding requires explicit Organisation administration")
		}
		admin := api.CredentialAdmin{Tenant: tenant, Verifier: adminVerifier, AllowOrganisation: organisationAdmin, AllowDecision: decisionObservationAdmin, Manage: func(ctx context.Context, grant, target, action string, credential governance.Credential) (*domain.Operation, error) {
			return governance.ManageCredential(ctx, adminStore, tenant, grant, target, action, credential, time.Now)
		}}
		mux := http.NewServeMux()
		if onboardingEnabled {
			mux.Handle("/v1/administration/organisation-onboarding", api.OrganisationOnboardingAdmin{Tenant: tenant, Verifier: adminVerifier, Apply: func(ctx context.Context, request governance.OrganisationOnboarding, signature string) (*domain.Operation, error) {
				return governance.OnboardOrganisationManager(ctx, adminStore, tenant, public, request, signature, time.Now)
			}, Inspect: func(ctx context.Context, request governance.OrganisationOnboarding, signature string) (string, *domain.Operation, error) {
				return governance.InspectOrganisationOnboarding(ctx, adminStore, tenant, public, request, signature, time.Now)
			}})
		}
		mux.Handle("/v1/administration/credentials", admin)
		if renewalEnabled {
			mux.Handle("/v1/scoped-credential-renewal", api.ScopedCredentialRenewal{Verifier: adminVerifier, Target: "product", Renew: func(ctx context.Context, grant, connection, newID string, until time.Time) (*domain.Operation, error) {
				return governance.RenewScopedCredential(ctx, adminStore, tenant, "product", grant, connection, newID, until, time.Now)
			}})
		}
		identityBinding := api.IdentityBindingAdmin{Tenant: tenant, Verifier: adminVerifier, Manage: func(ctx context.Context, manager, target, action string, binding governance.IdentityBinding) (*domain.Operation, error) {
			return governance.ManageIdentityBinding(ctx, adminStore, tenant, manager, target, action, binding, time.Now)
		}}
		mux.Handle("/v1/administration/identity-bindings", identityBinding)
		connectionAdmin := api.ConnectionAdmin{Tenant: tenant, Verifier: adminVerifier, AllowDecision: decisionObservationAdmin, Manage: func(ctx context.Context, manager, action string, connection governance.Connection) (*domain.Operation, error) {
			return governance.ManageConnection(ctx, adminStore, tenant, manager, action, connection, time.Now)
		}}
		mux.Handle("/v1/administration/connections", connectionAdmin)
		participantAdmin := api.ParticipantAdmin{Tenant: tenant, Verifier: adminVerifier, AllowOrganisation: organisationAdmin, Manage: func(ctx context.Context, manager, target, action string, participant governance.Participant) (*domain.Operation, error) {
			return governance.ManageParticipant(ctx, adminStore, tenant, manager, target, action, participant, time.Now)
		}}
		mux.Handle("/v1/administration/participants", participantAdmin)
		authenticationPolicyAdmin := api.AuthenticationPolicyAdmin{Tenant: tenant, Verifier: adminVerifier, AllowOrganisation: organisationAdmin, Manage: func(ctx context.Context, manager, target, action, id, issuer string, policy auth.AlgorithmPolicy) (*domain.Operation, error) {
			return governance.ManageAuthenticationPolicy(ctx, adminStore, tenant, manager, target, action, id, issuer, policy, time.Now)
		}}
		mux.Handle("/v1/administration/authentication-policies", authenticationPolicyAdmin)
		grantAdmin := api.GrantAdmin{Tenant: tenant, Verifier: adminVerifier, AllowOrganisation: organisationAdmin, AllowDecision: decisionObservationAdmin, Manage: func(ctx context.Context, manager, action string, grant governance.Grant) (*domain.Operation, error) {
			return governance.ManageGrant(ctx, adminStore, tenant, manager, action, grant, time.Now)
		}}
		mux.Handle("/v1/administration/grants", grantAdmin)
		authorityRead := api.AuthorityRead{Tenant: tenant, Verifier: adminVerifier, Lookup: func(ctx context.Context, managerID, nodeID string) (*domain.Node, error) {
			var result *domain.Node
			e := adminStore.InWriteTransaction(ctx, func(locked context.Context) error {
				actor, ok := auth.FromContext(locked)
				if !ok {
					return fmt.Errorf("authority denied")
				}
				position, e := adminStore.ResolveAsOf(locked, domain.AsOf{})
				if e != nil {
					return e
				}
				tx, e := adminStore.OpenTx(locked)
				if e != nil {
					return e
				}
				defer tx.Rollback()
				n, e := tx.GetNode(locked, nodeID, position)
				if e != nil {
					return e
				}
				if n == nil {
					return fmt.Errorf("authority denied")
				}
				kind, _ := n.Meta["kind"].(string)
				target, _ := n.Meta["target_ledger"].(string)
				productOrganisation := (kind == "authority-grant" || kind == "participant-credential" || kind == "external-identity-binding" || kind == "trusted-connection" || kind == "authentication-algorithm-policy") && (target == "product" || (organisationAdmin && target == "organisation"))
				decision := decisionObservationAdmin && target == "decision" && (kind == "authority-grant" || kind == "participant-credential" || kind == "trusted-connection")
				if !productOrganisation && !decision {
					return fmt.Errorf("authority denied")
				}
				allowed, e := governance.CheckGrant(locked, adminStore, managerID, actor.Participant, "manage", target, time.Now())
				if e != nil || !allowed {
					return fmt.Errorf("authority denied")
				}
				result = n
				return nil
			})
			return result, e
		}}
		mux.Handle("/v1/administration/authority", authorityRead)
		authorityHistory := api.AuthorityHistoryRead{Tenant: tenant, Verifier: adminVerifier, Lookup: authorityHistoryLookupWithDecision(adminStore, tenant, organisationAdmin, decisionObservationAdmin, time.Now)}
		mux.Handle("/v1/administration/authority-history", authorityHistory)
		if decisionAdminDSN := os.Getenv("GARDEN_ADMIN_DECISION_DSN"); decisionAdminDSN != "" {
			decisionAdmin, e := store.NewPostgresStore(decisionAdminDSN)
			if e != nil {
				return fmt.Errorf("Decision authority unavailable")
			}
			defer decisionAdmin.Close()
			approval := api.ApprovalAdmin{Tenant: tenant, Verifier: adminVerifier, AllowOrganisation: organisationAdmin, Approve: func(ctx context.Context, req api.ApprovalRequest) (*domain.Operation, error) {
				return governance.Approve(ctx, people, decisionAdmin, tenant, req.ApprovalGrant, req.TargetLedger, req.DecisionID, req.PlanID, req.PlanHash, req.Executor, req.ExecutionGrant, req.Expires, time.Now)
			}}
			mux.Handle("/v1/administration/approvals", approval)
			approvalRead := api.ApprovalRead{Tenant: tenant, Verifier: adminVerifier, Lookup: func(ctx context.Context, grantID, nodeID string) (*domain.Node, error) {
				actor, ok := auth.FromContext(ctx)
				if !ok {
					return nil, fmt.Errorf("authority denied")
				}
				position, e := decisions.ResolveAsOf(ctx, domain.AsOf{})
				if e != nil {
					return nil, e
				}
				tx, e := decisions.OpenTx(ctx)
				if e != nil {
					return nil, e
				}
				defer tx.Rollback()
				n, e := tx.GetNode(ctx, nodeID, position)
				if e != nil {
					return nil, e
				}
				kind, _ := n.Meta["kind"].(string)
				target, _ := n.Meta["target_ledger"].(string)
				if kind != "plan-approval" || (target != "product" && !(organisationAdmin && target == "organisation")) {
					return nil, fmt.Errorf("approval denied")
				}
				allowed, e := governance.CheckGrant(ctx, people, grantID, actor.Participant, "approve", target, time.Now())
				if e != nil || !allowed {
					return nil, fmt.Errorf("authority denied")
				}
				return n, nil
			}}
			mux.Handle("/v1/administration/approval", approvalRead)
		}
		mux.Handle("/", handler)
		handler = mux
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}
	drain := servicelifecycle.NewDrain(handler)
	server := &http.Server{Handler: drain, ReadHeaderTimeout: 5 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	fmt.Printf("listening %s\n", listener.Addr().String())
	select {
	case <-ctx.Done():
		// Close admission before stopping the listener. This controls only this
		// process; other services and database writers require separate fencing.
		drain.Begin()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			return fmt.Errorf("shutdown incomplete; outstanding outcomes remain unknown: %w", err)
		}
		if err := drain.Wait(shutdown); err != nil {
			return fmt.Errorf("drain incomplete; outstanding outcomes remain unknown: %w", err)
		}
		fmt.Println("service drain complete; reconcile any interrupted outcomes")
		return nil
	case err = <-done:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}

func validateProductObservation(enabled bool, ledgerID string, connectionRequired bool, authMode string, hasPublic bool) error {
	if enabled && (ledgerID != "product" || !connectionRequired || (authMode != "oidc" && !hasPublic)) {
		return fmt.Errorf("Product observation requires a Product Ledger, authenticated participants and Trusted Connections")
	}
	return nil
}

// The local operational profile must never expose a verifier capable of
// signing, or rely on the synthetic container-binding override. OIDC mode
// accepts only public verification material; an Ed25519 public key, when
// present, is restricted to owner administration. This does not establish
// database privilege isolation or protected key custody.
func validateOperationalProfile(profile, authMode, symmetricKey, publicKey, containerBind string) error {
	if authMode != "legacy" && authMode != "oidc" {
		return fmt.Errorf("unknown authentication mode")
	}
	if authMode == "oidc" && symmetricKey != "" {
		return fmt.Errorf("OIDC authentication cannot use a signing key")
	}
	switch profile {
	case "":
		if authMode == "legacy" && (symmetricKey == "") == (publicKey == "") {
			return fmt.Errorf("configure exactly one authentication verifier")
		}
		return nil // Existing synthetic profiles retain their explicit configuration.
	case "local-owner":
		if symmetricKey != "" || publicKey == "" || containerBind != "" {
			return fmt.Errorf("local owner profile requires public-key verification and loopback binding")
		}
		return nil
	case "hosted":
		if authMode != "oidc" || symmetricKey != "" || containerBind != "" {
			return fmt.Errorf("hosted profile requires OIDC and loopback binding")
		}
		return nil
	default:
		return fmt.Errorf("unknown operational profile")
	}
}

// Hosted is a fail-closed candidate profile, not a complete deployment or
// network isolation guarantee. Identity and connection enforcement remain
// separate from Garden authority at the effect boundary.
func validateHostedSecurity(profile string, dpop, nonce, connection bool, issuer, cert, key string) error {
	if profile != "hosted" {
		return nil
	}
	u, err := url.Parse(issuer)
	if !dpop || !nonce || !connection || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || cert == "" || key == "" {
		return fmt.Errorf("hosted profile requires HTTPS OIDC, DPoP, connection enforcement and TLS")
	}
	return nil
}

func binaryEnv(name string) (bool, error) {
	switch os.Getenv(name) {
	case "", "0":
		return false, nil
	case "1":
		return true, nil
	default:
		return false, fmt.Errorf("invalid %s", name)
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "garden-ledger:", err)
		os.Exit(1)
	}
}
