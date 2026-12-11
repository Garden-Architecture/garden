# 0009: Initial evidence-scoped stewardship evaluation

Status: experimental, 26 November 2026.

A Work-specific evaluator accepts a configured expectation and a versioned relationship view, returning a missing finding only if the supplied source is marked complete. Unavailable or restricted input yields indeterminate; there is no universal requirement, score, automatic action or authoritative coherence store. An authenticated local HTTP relationship read is exercised in the existing PostgreSQL integration test before evaluation. The response carries the source position.

The caller currently assembles the view and asserts completeness; the API provides only broad Ledger-level read scope, not full record-level disclosure or a cross-Ledger authorised working set. The rule does not verify endpoint status, exceptions, ownership or authority, and finding evidence/provenance is minimal. No Core API/CLI, persisted finding acknowledgement, deterministic historical rule reconstruction, or change-triggered re-evaluation is implemented. It does not satisfy Coherence F1 acceptance.
