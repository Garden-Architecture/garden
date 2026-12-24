# Separate persistent synthetic Garden candidate

This is a **synthetic-only candidate**, not a safe owner-controlled Garden for real context. Its state is `.garden-first`, separate from `.garden-dev`, with a separately labelled Docker network, container and volume. The issuer key and database administrator password are readable by the same macOS account as the developer. The Product service has administrator database access. Do not import the actual Product Tree or other real data into it.

From the repository, the verified local commands are:

- `scripts/first-garden.sh provision` — create the separate synthetic candidate once; repeat provisioning checks identity and preserves it.
- `scripts/first-garden.sh start`, `status`, `verify`, `stop` — manage and inspect its database and Product process without removing data.
- `scripts/first-garden.sh interact` — run a synthetic participant work session with scoped progress and evidence.
- `scripts/first-garden.sh negative` — test selected denied changes without appending Product history.
- `scripts/first-garden.sh renew` — perform privileged synthetic maintenance while the finite manager grant remains valid; issue a new participant credential and revoke the old one. Previous token files remain retained in the private state directory.
- `scripts/first-garden.sh fingerprint` — print Product, People and Decision operation counts and comparison digests.
- `scripts/first-garden.sh backup` — create a non-overwriting local synthetic PostgreSQL dump and evidence bundle.
- `scripts/first-garden.sh restore-test <backup-basename>` — restore to a new retained database and evidence directory on the same server, compare selected rows, and test a new scoped action and recovered evidence association. The original is not reset.

The backups are local, unencrypted and not protected against a same-account or administrator adversary. They do not include or recover the issuer private key, and database and evidence snapshots are not proven atomic under concurrent writers. Older backups made before evidence bundles were added are retained but the current restore test refuses them as incomplete. After renewal, a backup must contain the new credential before it can be used with the new participant token. If a restore fails, its database and evidence copy are retained; only its labelled test service is stopped.

The token is short-lived and authority intervals are finite. This is a deliberate experimental limit, not a general architectural rule. Secure owner enrolment, separate issuer custody, trusted persistence with restricted SQL credentials, independent authority services, full operational restore and migration approval remain open. See ADR 0025 for the synthetic candidate's readiness limits.
