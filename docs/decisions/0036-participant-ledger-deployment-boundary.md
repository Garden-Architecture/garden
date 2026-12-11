# 0036: Participant and Ledger deployment boundary

Status: implementation clarification, 29 November 2026. This applies existing published responsibilities; it does not amend a standard or authorise provisioning.

The Kernel/Ledger Standard §§2, 5, 18 and 22 and Garden Architecture §§59, 64, 66 and 130 distinguish authoritative Kernel-governed Ledgers from participant Runtime, Coherence and Core and explicitly permit separate deployment. A Ledger identity is a logical authority boundary. A participant cache or provisional record does not become authoritative through physical separation.

The synthetic dev composition previously contained its own approved-plan staging and reconciliation sequence. Reuse the existing Runtime staging, coordinator and Ledger registry through a participant-side coordination function that accepts independent persistence and routing. Record uncertainty before dispatch; resolve through an authenticated authoritative receipt matching the exact plan and hash. The Ledger remains responsible for Gate, approval and domain validation at the effect boundary. A repeated local observation requires a fresh authorised history read.

Unit tests cover response loss, unavailable and conflicting history and no repeated apply. The disposable PostgreSQL service integration verifies the shared coordinator and idempotent receipt. It does not prove separate host deployment, a governed Trusted Connection, broad offline work or production readiness. The local-only HTTP transport and macOS-oriented protected installation remain explicit gaps; do not infer that a private tunnel alone supplies connection governance.
