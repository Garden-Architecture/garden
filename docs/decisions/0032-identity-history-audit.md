# ADR 0032: Scoped identity-history audit

Status: synthetic implementation; not deployed to an existing Garden.

A separately authenticated `ledger.audit-identities:<ledger>` scope permits a bounded read-only existence check against that Ledger's authoritative creation history for Node, Relationship and Material identities. The response is tenant- and Ledger-qualified and states the recorded history position. Retired identities remain observed. Identity existence is sensitive context: ordinary read, plan and apply scopes do not imply this audit scope. The owner or another legitimate credential manager must explicitly issue a scoped credential; this change does not alter any existing binding.

The store reads each batch in a read-only repeatable-read transaction. The participant's initial-load helper checks batches against the same tenant, Ledger and recorded position, rejects duplicate candidates and response mismatches, and fails if the position changes. Its result is not a reservation, does not authorise import, does not search other Ledgers or external systems, and cannot prove completeness beyond the retained authoritative history and trusted persistence boundary. A later write can change the answer; normal plan basis, Gate authorisation, graph validation and uniqueness enforcement remain necessary.

Isolated PostgreSQL tests check a retired Node, absent identity, ordinary-credential denial and scoped access; the authenticated CLI tests 513 synthetic candidates across batches. Separate unit tests reject position drift and duplicate input. No actual Product Tree, operational credentials or existing Garden were queried or changed.

The candidate CLI additionally supports non-executing initial-load preparation: it rejects an identity already seen in the audit, creates a provisional plan and verifies that the plan's recorded basis equals the audit position. A race can leave a persisted but unapproved plan; this is disclosed and does not establish an effect. The resulting plan still needs field reconciliation, exact approval and stale-basis enforcement at execution.
