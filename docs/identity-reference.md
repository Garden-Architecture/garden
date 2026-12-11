# Portable synthetic identity reference

`cmd/garden-oidc-reference` is a deliberately small OIDC/OAuth fixture for exercising the Garden authentication boundary. It is not a production identity provider, a Kernel/Ledger dependency or an operational recovery design. Any conforming provider that publishes discovery and JWKS metadata and issues acceptable signed access tokens can replace it without changing governed Garden identity.

## Demonstrated flows

The fixture provides:

- OIDC discovery and a stable RSA JWKS endpoint;
- authorisation code with S256 PKCE for a synthetic human participant;
- client credentials for independently configured software and service clients;
- RS256 access tokens with RFC 9068-style `at+jwt` headers, exact `garden-api` audience, issuer, subject, issue/expiry times, token identifier and protocol scopes;
- optional DPoP token-endpoint proofs whose verified key thumbprint is placed in the issued access token; and
- a correctly signed OIDC ID token for the human client only. The Ledger API deliberately does not accept that ID token as an access token.

Each external subject has a separate, versioned People Ledger identity binding created under a current manager grant. Scope is intersected between the provider token and binding, while participant identity and tenant come only from the binding. Possession of a provider account, client secret or protocol scope does not grant Garden authority or approval.

## Verification

Run from the repository root:

```sh
./scripts/verify-identity-reference.sh
```

The script detects either `docker-compose` or the `docker compose` plugin. It:

1. allocates a unique temporary directory and verifies its canonical prefix, owner, non-link status and session marker before use or cleanup;
2. chooses random loopback-only ports and a lowercase, random Compose project;
3. renders and checks the configuration for external volumes, networks, links, fixed container names and existing project resources before starting;
4. creates one project-scoped, disposable volume for the synthetic signing key and initialises it in a one-shot container;
5. waits for `SELECT 1` against the named PostgreSQL database, not merely server readiness, and for issuer discovery;
6. obtains real human, software and service tokens over HTTP and exercises them against the actual Ledger verifier, People bindings, Gate, plan/apply history and authorisation provenance;
7. proves a previously authenticated binding cannot apply after revocation, then restarts the provider and the Ledger verifier while retaining the same governed identity and signing key; and
8. removes only that generated Compose project's containers, network and volume plus the verified current-session temporary directory.

No real user, Garden context, credential, recovery archive or actual data is used. The provider listens on random host-loopback ports. The synthetic signing key exists only in the generated project volume; it has no production authority. The fixture is intentionally light enough for the existing development Docker VM and does not require an additional hosted service. It can serve synthetic HTTPS with a matching test certificate and key for the separately composed hosted-profile test; that does not establish production TLS or identity-provider operations.

## Replacement and operational limits

The fixture is a conformance aid, not a conformance claim. It does not provide production account lifecycle, consent, MFA, password reset, multiple user federation, refresh-token rotation, key rollover, production TLS administration, high availability, independent encrypted backup, disaster recovery, workload federation or operational monitoring. Static synthetic users and clients are configured for test automation only. Its token-endpoint proof replay store is in memory and resets on restart; it is unsuitable for independently scaled or production issuers. The participant CLI obtains sender-constrained client-credentials tokens and generates request proofs against this fixture. External provider interoperability, operational issuer custody and independent provider recovery remain open.

Real deployment requires an owner-selected provider or equivalent, protected issuer configuration and signing-key custody, recoverable identity data, governed binding migration and revocation, TLS and network policy appropriate to the host, audited availability and a destination-specific recovery exercise. Restarting a container is not a backup. Provider compromise or unavailability must continue to fail closed and must never manufacture Garden authority.
