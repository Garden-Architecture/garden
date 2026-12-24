# Developer Preview — scoped participant observation update

This source-only update extends the Developer Preview with the bounded, governed observation foundation demonstrated during Increment 1A. It retains the previously published Garden Browser, shared UI, Garden Studio and Garden Explorer source from the public baseline; uncommitted candidate Browser work is not imported. No operational Garden data, credentials, executable Plans, private journals or private development history are included.

## Demonstrated capabilities

- **Independently governed observation.** Opt-in scoped services and participant Runtime/CLI paths support authorised Product subtree, Organisation Goal, Decision and Material observation. Product, Organisation, Decision and Material disclosure use independent People Ledger authority, exact resource, purpose, policy and credential scope, and a Trusted Connection. Authority for one domain or target does not imply authority for another, and Decision evidence references are not dereferenced.
- **Durable Decision Ledger identity and governance.** Decision Ledgers can be founded with a durable identity or adopted from existing ledgers without rewriting historical records. Adoption requires explicit authority, verified tenant and Ledger provenance, a compatible Decision validator and concurrent-change protection. Historical records remain distinguishable from operations accepted under the adopted validator.
- **Participant lifecycle and reconciliation.** Owner tooling supports scoped participant enrolment and revocation with durable journals, deterministic revocation ordering, interruption recovery and authority-history reconciliation. Product and Organisation bindings remain compatible with optional independent Decision observation authority.
- **Independent concurrent participant understanding.** Disposable PostgreSQL acceptance exercises two independently authenticated software participants with distinct identities, credentials and Trusted Connections observing overlapping, non-identical authorised interests against actual Ledger services.
- **Fresh-process reconstruction.** A new participant process reconstructs authorised understanding from the Garden and its governed credentials without relying on conversation history, handover documents or another participant's Runtime state.
- **Runtime interest isolation.** Participant interests and retained context are local to each participant. Releasing one participant's interests does not affect another participant or durable Ledger state; revoking a participant prevents subsequent disclosure without disrupting another participant.
- **Structured disclosure and provenance.** Observation preserves source identity, recorded positions, disclosure provenance and explicit `fresh`, `restricted`, `unauthenticated` and `unavailable` outcomes. Non-disclosure is not treated as absence, and unavailable sources are distinguished from restricted knowledge.
- **Provider-independent observation.** Observation contracts use standard participant credentials and Runtime boundaries rather than requiring a particular identity provider, model provider or orchestration framework.

## Portability correction

Local backup staging, service-state, synthetic restore and recovered-service ownership checks now select GNU or BSD `stat` syntax explicitly instead of assuming macOS BSD flags. The same fail-closed ownership, path-identity, marker and symlink protections apply on macOS and Linux. Focused non-root GNU/Linux verification exercises the backup staging, cleanup and script ownership-check paths.

## Container verification correction

The synthetic Compose fixture now receives explicit source provenance from the verification harness at build time instead of requiring `.git` inside the application image. CI derives the revision from the checkout, verifies it against `GITHUB_SHA`, records whether the checkout is modified and fails closed when provenance is missing or invalid. No revision is fabricated and the container does not need Git history.

The Compose command runs an explicit `container-demonstration` scope covering governance, projection rebuild, restart history, revocation, denial, observation provenance and external-observation checks. Independent backup and restoration remain coordinated externally by the full host verification harness, `scripts/synthetic-garden.sh` in `full` scope, which provisions separate labelled source and recovery PostgreSQL containers. The container manifest records its scope and `independent_database_recovery: false`, and the fixture uses no privileged container, Docker socket mount or extra runtime dependency.

## Acceptance boundary

These capabilities are demonstrated by unit, Runtime, CLI and disposable PostgreSQL tests using synthetic identities, synthetic Garden data and local services. They do not establish live operational acceptance against an operational Garden, production identity-provider or key custody, off-host recovery, governed execution, autonomous development or production readiness. Observation never confers approval, execution, administration or Ledger-wide observation authority. Full Appendix C/F1 acceptance and architectural conformance remain incomplete.

See the README for setup, verification commands and current limitations. Publication does not imply that the implementation is suitable for operational use.
