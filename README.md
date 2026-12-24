# Garden Architecture — Developer Preview

Garden Architecture is an open architecture for durable, contextual and governed participation by people and software. It explores a **post-agentic** approach: intelligence and tools can change while people and organisations retain their knowledge, continuity and authority.

This repository contains an experimental reference implementation and demonstrations. It is being developed using Garden Architecture itself, a practice called *Garden Inception*. The architecture does not require Go, this repository, a particular Runtime representation or a particular provider. Independent implementations are welcome.

This is a developer preview, not a production system or a claim of full architectural conformance. Examples use synthetic data. No operational Garden, credentials or private Product knowledge are included.

## Start here

- [Garden Architecture](https://businessgardening.com/docs/garden-architecture/) and its [Ledger / Kernel Standard](https://businessgardening.com/docs/ledger-kernel/) describe the architecture and authoritative change.
- The [Product Tree Standard](https://businessgardening.com/docs/product-tree/) describes portable Product knowledge.
- [Contributing](CONTRIBUTING.md), [security reporting](SECURITY.md), [provenance](docs/provenance/) and [release notes](RELEASE_NOTES.md) explain the source and its current limits.

## Components

- **Kernel and Ledgers** provide generic planning, validation, concurrency and authoritative recording, with independently governed domain meaning and history.
- **Scoped observation and participant authority** provide opt-in, exact-resource Product, Organisation, Decision and Material observation through independent People Ledger disclosure authority, Trusted Connections, participant credentials and Runtime interests. Owner-tool participant enrolment, revocation and authority-history reconciliation compose these boundaries; they do not grant broader Ledger observation or execution authority.
- **Garden Gate** evaluates authority and conditions for consequential actions; its lifecycle interface and recovery policies are bounded experiments.
- **Runtime Store** assembles working context, tracks interests and provisional work, and reconciles results. Its partial, progressive acquisition is not a complete Ledger replica or an authority.
- **Core and Coherence** coordinate participation and evaluate implications; findings do not grant authority.
- **Garden Browser** is a Tauri, React and TypeScript native shell. Its independent [shared UI library](components/browser/packages/ui/) and **Garden Studio** demonstrator provide Session and Arrangement components. **Garden Explorer** demonstrates a compact Session perspective for Product knowledge through an authenticated Runtime. The layered Organisation Explorer and Organisation Ledger are experimental; live operational Organisation Goal integration in the Browser is not included in this preview.

The repository also contains bounded experiments in cross-Ledger composition, qualified relationship records and Product Tree exchange. Sources retain independent identities and positions; demonstrations do not imply atomic transactions across Ledgers or general interoperability. Some paths require explicit service configuration, credentials and authority; operational onboarding and hosted deployment are not included here.

## Bounded participant observation

The implementation includes opt-in scoped observation services and participant Runtime/CLI commands for:

- an authorised Product node and its immediately contained children within an explicitly scoped subtree root;
- one Organisation Goal under an independent Organisation grant;
- one Decision-owned record, its bounded relationships and evidence references;
- explicitly associated Material metadata or content under separate Material grants; and
- Product contribution assertions composed with an independently authorised Organisation Goal read.

Each target uses independent People Ledger disclosure authority, exact resource, purpose, policy and credential scope, and a Trusted Connection. Product, Organisation, Decision and Material authority are independent: authority for one does not imply authority for another. Decision evidence references are not dereferenced, and contribution context consists of independent Ledger reads rather than an atomic cross-Ledger snapshot.

Participant-side Runtime interests describe demand only and can be released without changing another participant or durable Ledger state. Commands preserve source tenant, recorded positions, object identity and disclosure provenance, and report structured `fresh`, `restricted`, `unauthenticated` or `unavailable` outcomes. The Runtime has no separate `absent` state: non-disclosure maps to `restricted` or `unauthenticated`, while missing or unreadable source content maps to `unavailable`. These paths do not fall back to Ledger-wide observation or grant approval, execution, administration or autonomous development authority. Observation uses provider-independent contracts; optional OIDC/DPoP adapters use standard interfaces rather than requiring a particular identity provider or model provider.

Disposable PostgreSQL acceptance has exercised independently authenticated participants with distinct identities, credentials and Trusted Connections observing overlapping, non-identical authorised interests concurrently. It has also exercised a fresh participant process reconstructing authorised understanding without conversation history or handover documents. These are synthetic acceptance checks only; they do not establish live operational acceptance, governed execution, autonomous development or production readiness.

## Try the Browser and Studio

On macOS, install Node.js 22 or later, npm, Rust and Xcode command-line tools. Linux also requires the [Tauri 2 system prerequisites](https://v2.tauri.app/start/prerequisites/). From a fresh checkout:

```sh
npm ci --prefix components/browser
npm test --prefix components/browser
npm run build --prefix components/browser
npm run desktop --prefix components/browser
```

Open **Garden Studio** from the Browser launcher to explore the demonstrator. It uses simulated data and does not need a Garden service. See [Browser instructions](components/browser/README.md) for the native build and the limits of Explorer configuration.

## Build and verify the foundation

Use Go 1.27.5, Node.js 25 or 26, Python 3, Docker and Docker Compose in a disposable development environment. Full verification additionally requires `age` and `age-keygen`; Docker must point to a development daemon, never an operational Garden. Scripts create and clean up identified synthetic resources.

```sh
npm ci --prefix components/registry
npm run typecheck --prefix components/registry
npm run build --prefix components/registry
npm test --prefix components/registry
python3 -m unittest discover -s tests
./scripts/verify.sh
```

The standalone TypeScript suite skips service-dependent cases. The full script uses disposable PostgreSQL and a separate recovery database; see [synthetic demonstration](docs/synthetic-demo.md), [deployment notes](docs/deployment-reference.md) and [development storage](docs/development-storage.md). Network access may be needed for locked dependencies or container images.

For an additional independently managed synthetic Ledger and participant composition:

```sh
./scripts/verify-separate-composition.sh
```

The pinned `deploy/compose.synthetic.yml` demonstration is a narrower container composition check. It requires explicit source provenance at build time, verifies governance, projection, restart, revocation, denial and provenance behaviour, and fails closed when provenance is missing or invalid. It does not receive Docker access or claim independent database recovery; backup and restoration remain coordinated externally by `scripts/synthetic-garden.sh` through `./scripts/verify.sh`, which provisions separate labelled source and recovery containers.

The scripts use synthetic credentials and data. Never point them at an actual Garden or reuse real secrets in fixtures.

## Deployment and limitations

- The local owner profile uses a project-specific credential mechanism. OIDC/DPoP integration and the self-hosted identity reference have synthetic test coverage; they do not establish a production identity provider or hosted service.
- Scoped observation is an experimental opt-in composition. Legacy Product read authority remains Ledger-wide where that capability is granted. Service, database and host administrators retain privileged access, and recovery demonstrated in local synthetic environments does not establish loss-of-host or off-host recovery.
- The participant and Ledger can be deployed independently in principle; the supplied examples do not establish full cross-host operation, availability, isolation or production hardening.
- Durable Ledger identity, founding and governed adoption of existing Decision Ledgers are exercised against disposable PostgreSQL. They establish bounded source-identity and validator compatibility, not historical validity inferred from schema checks, live cutover or production key custody.
- The Product, Work, Content and other domain implementations and the full Appendix C/F1 acceptance criteria remain incomplete. A passing demonstration is evidence of the exercised behaviour only. Observation does not demonstrate governed execution or autonomous development.

See [deployment notes](docs/deployment-reference.md), [architectural decisions](docs/decisions), [conformance notes](docs/conformance) and [provenance](docs/provenance). Consult [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes. Do not include sensitive data in public reports.

## Contribute

Useful areas for independent work include Kernel and Ledger conformance, alternative Runtime implementations, domain semantics, disclosure and delegated authority, continuity and recovery, cross-host interoperability, accessible UI components and repeatable performance testing. Please use synthetic fixtures and distinguish verified behaviour from intended architecture.

## Licence and attribution

Garden Architecture is distributed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE), [third-party notices](THIRD_PARTY_NOTICES.md) and [provenance](docs/provenance/). Included Lexend fonts retain their SIL Open Font License notices in the shared UI package.
