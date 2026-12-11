# Contributing to the Developer Preview

This is an experimental reference implementation licensed under the Apache License 2.0. Contributions are subject to the project licence and applicable third-party terms.

Read the README, relevant architectural decisions and provenance before changing a boundary. Keep Kernel mechanics, Ledger authority, participant working context and Gate responsibilities distinct. Use small, reviewable changes and explain the behaviour, relevant tests, unverified cases and limitations. Preserve uncertainty when an operation or observation is unresolved.

Run the applicable Go, TypeScript and synthetic integration checks in isolated environments. Fixtures must contain only synthetic data. Do not commit actual Garden context, private keys, tokens, backups, personal information or service data. Do not test against an operational Garden, publish images, or change a release workflow as part of ordinary verification.

For security issues, use the private reporting route described in [SECURITY.md](SECURITY.md); do not include exploit details or credentials in a public issue. Public repository access does not imply a production support commitment.
