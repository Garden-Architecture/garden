# ADR 0028: Read-only initial-load context audit

Status: preparation only. This does not approve or perform an import, establish target authority or amend the Product Tree Standard.

The migration preparation must retain the meaning and evidence of the current Product, including its Work Item obligations and prior context. `scripts/audit_migration_context.py` compares mapped Product, Goal and Job fields and their parent relationships, and each Work Item table row, against the structured preview for identity, title, description, acceptance text, increment, status and dependencies. It also inventories locally available context, decisions, provenance and standing guidance by path, size and SHA-256 without copying their contents or writing to a Ledger. The generated audit is a local snapshot and may become stale as files evolve.

The inventory intentionally gives every source a null target locator. A local file and its hash are not yet an accessible, governed, recoverable Material in the target Garden. Historical Product Tree snapshots and appendices remain source Materials or guidance, not extra hierarchy nodes. Semantic appropriateness, preamble and appendix mapping, visibility, actual target conflicts, portable provenance and a complete exact initial-load plan require further reconciliation. The owner must explicitly approve any real import and authority cutover.

Evidence: Python tests check bounded field mapping and rejection of changed Product Tree meaning or acceptance information and symlinked sources; the actual current tree was audited locally. The audit is not evidence of Product Ledger import, a target Material store or owner approval.
