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
- **Garden Gate** evaluates authority and conditions for consequential actions; its lifecycle interface and recovery policies are bounded experiments.
- **Runtime Store** assembles working context, tracks interests and provisional work, and reconciles results. Its partial, progressive acquisition is not a complete Ledger replica or an authority.
- **Core and Coherence** coordinate participation and evaluate implications; findings do not grant authority.
- **Garden Browser** is a Tauri, React and TypeScript native shell. Its independent [shared UI library](components/browser/packages/ui/) and **Garden Studio** demonstrator provide Session and Arrangement components. **Garden Explorer** demonstrates a compact Session perspective for Product knowledge through an authenticated Runtime. The layered Organisation Explorer and Organisation Ledger are experimental; live Organisation Goal integration is not included in this preview.

The repository also contains bounded experiments in cross-Ledger composition, qualified relationship records and Product Tree exchange. Sources retain independent identities and positions; demonstrations do not imply atomic transactions across Ledgers or general interoperability. Some paths require explicit service configuration, credentials and authority, and the onboarding of an Organisation authority is not included here.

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

Use Go 1.25, Node.js, Python 3, Docker and Docker Compose in a disposable development environment. Full verification additionally requires `age` and `age-keygen`; Docker must point to a development daemon, never an operational Garden. Scripts create and clean up identified synthetic resources.

```sh
npm ci --prefix components/registry
npm run typecheck --prefix components/registry
npm run build --prefix components/registry
npm test --prefix components/registry
python3 -m unittest discover -s tests
./scripts/verify.sh
```

The standalone TypeScript suite skips service-dependent cases. The full script uses disposable PostgreSQL and a separate recovery database; see [synthetic demonstration](docs/synthetic-demo.md), [deployment notes](docs/deployment-reference.md) and [development storage](docs/development-storage.md). Network access may be needed for locked dependencies or container images.

## Contribute

Useful areas for independent work include Kernel and Ledger conformance, alternative Runtime implementations, domain semantics, disclosure and delegated authority, continuity and recovery, cross-host interoperability, accessible UI components and repeatable performance testing. Please use synthetic fixtures and distinguish verified behaviour from intended architecture.

## Licence and attribution

Garden Architecture is distributed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE), [third-party notices](THIRD_PARTY_NOTICES.md) and [provenance](docs/provenance/). Included Lexend fonts retain their SIL Open Font License notices in the shared UI package.
