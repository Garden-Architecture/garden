# Synthetic demonstration

The demonstration uses synthetic data and disposable PostgreSQL containers. It is not an operational deployment, a recovery plan for actual data, or full architectural acceptance. Use a development Docker daemon and a clean checkout, and preserve any existing Docker projects and Gardens.

Prerequisites are Go 1.27.5, Node.js 25 or 26, Python 3, Docker/Compose, `age` and `age-keygen`; see README. Install locked TypeScript dependencies, then run:

```sh
npm ci --prefix components/registry
./scripts/verify.sh
```

The verification creates named or identified synthetic resources, runs tests including a synthetic Garden and recovery exercise, and removes only the resources created by those scripts. Review the scripts and daemon context first. Network access may be required for pinned dependencies and container images. A failed run or skipped integration case must not be reported as a pass. The additional `./scripts/verify-separate-composition.sh` exercises independently managed synthetic Ledger and participant compositions on one Docker host.

## Container demonstration

The `synthetic-demo` Compose fixture is a bounded application-level demonstration, not an independent database recovery exercise. Because `.git` is excluded from the image build context, CI supplies and verifies explicit provenance before invoking the fixture:

```sh
export GARDEN_SOURCE_REVISION="$(git rev-parse --verify HEAD)"
export GARDEN_SOURCE_MODIFIED=false
docker compose -f deploy/compose.synthetic.yml up --build --exit-code-from demonstration
```

The demonstration validates those values, records them in its run manifest and fails closed when they are missing or invalid; it never fabricates a revision or falls back to Git inside the image. It verifies governance, projection rebuild, restart history, connection revocation, denial and observation provenance with no privileged container or Docker socket. Independent backup and restoration remain the responsibility of the full host verification harness: `./scripts/verify.sh` runs `scripts/synthetic-garden.sh` in `full` scope with separate labelled source and recovery containers. The container manifest therefore reports `verification_scope: container-demonstration` and `independent_database_recovery: false`. Do not treat the Compose demonstration alone as full recovery acceptance.

The source includes container definitions for this synthetic exercise; no container image is a release artefact. The samples do not configure production identity, off-host recovery or public network exposure. Never supply real credentials or Product data to the fixtures.
