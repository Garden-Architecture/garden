# Garden Architecture — Developer Preview 0.1

Garden Architecture is an open architecture for coherent, evolving organisations in which people and software participate through shared context, governed change and durable organisational memory.

It provides architectural foundations for a post-agentic approach to computing, in which intelligence can change without losing organisational knowledge, continuity or authority.

This repository contains the experimental reference implementation of Garden Architecture.

Garden Architecture is itself being developed using Garden Architecture — a practice we call **Garden Inception**.

Developer Preview 0.1 invites developers to explore the implementation, understand its architectural boundaries and contribute to its evolution. It is not yet intended for production use.

## Published architecture and standards

- [Garden Architecture specification](https://businessgardening.com/docs/garden-architecture/download.md)
- [Ledger Kernel standard](https://businessgardening.com/docs/ledger-kernel/download.md)
- [Product Tree standard](https://businessgardening.com/docs/product-tree/download.md)

These links refer to the published documents. Architectural decisions and implementation work in this repository can reflect subsequent development and do not by themselves constitute a published revision of those specifications.

## What is included

The source contains a Go Ledger/Kernel, Product validation, authority and Gate mechanisms, a TypeScript registry and participant client, synthetic fixtures, and architectural decisions. Container and Compose definitions are source for local synthetic testing; this preview does not distribute container images, compiled packages or a hosted service. The actual Product context, Garden data, credentials, private keys and private Git history are not included.

## Build and run synthetic verification

Use a clean, disposable development environment with Go 1.25, Node.js 26, Python 3, Docker and Docker Compose. The full verification also requires `age` and `age-keygen`. Docker must point to a development daemon, not a production or operational Garden. The scripts use uniquely identified synthetic resources; inspect their cleanup and local daemon configuration before running them.

```sh
npm ci --prefix components/registry
npm run typecheck --prefix components/registry
npm run build --prefix components/registry
npm test --prefix components/registry
python3 -m unittest discover -s tests
./scripts/verify.sh
```

`verify.sh` runs the combined checks, including disposable PostgreSQL integration, identity-reference composition and a synthetic Garden with a separate recovery database. It requires network access to obtain pinned packages or container images when they are not cached. The standalone TypeScript suite may skip integration cases that the PostgreSQL harness runs. Report actual passes, failures and skips; do not substitute unit tests for integration evidence. See [the synthetic demonstration](docs/synthetic-demo.md) and [development storage](docs/development-storage.md).

For an additional independently managed synthetic Ledger and participant composition:

```sh
./scripts/verify-separate-composition.sh
```

The scripts use synthetic credentials and data. Never point them at an actual Garden or reuse real secrets in fixtures.

## Limitations

- The local owner profile uses a project-specific credential mechanism. OIDC/DPoP integration and the self-hosted identity reference have synthetic test coverage; they do not establish a production identity provider or hosted service.
- Service, database and host administrators retain privileged access. Product read authority is Ledger-wide, not per-Material. Recovery demonstrated in local synthetic environments does not establish loss-of-host or off-host recovery.
- The participant and Ledger can be deployed independently in principle; the supplied examples do not establish full cross-host operation, availability, isolation or production hardening.
- The Product, Work, Content and other domain implementations and the full Appendix C/F1 acceptance criteria remain incomplete. A passing demonstration is evidence of the exercised behaviour only.

See [deployment notes](docs/deployment-reference.md), [architectural decisions](docs/decisions), [conformance notes](docs/conformance), and [provenance](docs/provenance). Consult [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes. Do not include sensitive data in public reports.

## Licence

Garden Architecture is distributed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE), [third-party notices](THIRD_PARTY_NOTICES.md) and [provenance](docs/provenance/) for attribution and retained licence information.
