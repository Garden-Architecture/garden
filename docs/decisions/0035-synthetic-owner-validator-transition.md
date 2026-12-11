# ADR 0035: Owner-controlled synthetic validator transition

Status: isolated test candidate; not yet run in the protected owner account.

The protected synthetic source has a continuing owner-manager authority, while its earlier short-lived owner execution and approval credentials may have expired. A narrowly scoped owner command establishes separate one-hour owner approval and execution grants and a separate credential under that existing manager authority. It proposes only the fixed Product validator transition from v1 to v3, checks the returned plan's exact contents, records a Decision approval, then executes and verifies the resulting Ledger operation. Authority, approval and effect evidence are retained separately under new owner-account state names; earlier setup, participant and recovery state are not replaced.

The command is pinned to the existing synthetic source service certificate and refuses the recovered service identity. It is not a general governance mechanism or an authorisation to operate a real Product. Each attempted consequential step is recorded before submission. On a lost response, subsequent invocation reconciles authoritative history; it does not infer failure or blindly repeat an uncertain effect. A recovered effect must identify the expected previous validator and match the exact plan and approval.

Isolated PostgreSQL and TLS tests exercise lost responses during authority creation, approval and effect, subsequent reconciliation, idempotent retry and the active-validator check. The protected-account execution and a subsequent independently authenticated operation remain outstanding. Service, owner-key and infrastructure administrators remain trusted.
