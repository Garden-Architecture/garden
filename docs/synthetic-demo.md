# Synthetic demonstration

The demonstration uses synthetic data and disposable PostgreSQL containers. It is not an operational deployment, a recovery plan for actual data, or full architectural acceptance. Use a development Docker daemon and a clean checkout, and preserve any existing Docker projects and Gardens.

Prerequisites are Go 1.27.5, Node.js 25 or 26, Python 3, Docker/Compose, `age` and `age-keygen`; see README. Install locked TypeScript dependencies, then run:

```sh
npm ci --prefix components/registry
./scripts/verify.sh
```

The verification creates named or identified synthetic resources, runs tests including a synthetic Garden and recovery exercise, and removes only the resources created by those scripts. Review the scripts and daemon context first. Network access may be required for pinned dependencies and container images. A failed run or skipped integration case must not be reported as a pass. The additional `./scripts/verify-separate-composition.sh` exercises independently managed synthetic Ledger and participant compositions on one Docker host.

The source includes container definitions for this synthetic exercise; no container image is a release artefact. The samples do not configure production identity, off-host recovery or public network exposure. Never supply real credentials or Product data to the fixtures.
