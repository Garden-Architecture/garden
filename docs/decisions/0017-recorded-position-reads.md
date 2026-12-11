# 0017: Ledger-qualified recorded-position reads

Status: experimental, 27 November 2026.

Authenticated Node and relationship reads may request a recorded operation position on the particular Ledger service being queried. The service rejects malformed, duplicate, negative and future positions; it resolves omitted positions to the current head. The TypeScript registry adapter forwards a bounded decimal position and the response retains its tenant, Ledger and actual recorded position. Reads reconstruct from authoritative history through the existing store, rather than trusting a current projection.

This is not effective-time support, wall-clock knowledge-time reconstruction, a complete temporal contract, record-level disclosure, a cross-Ledger snapshot, or proof that independently queried Ledger positions are mutually consistent. Current Ledger-wide authorisation also does not establish a historic participant's former access. The PostgreSQL integration suite covers position zero, a Node not yet present at that position, rejection of a future position and duplicate selectors, and denied access to a restricted Ledger. Additional history and lifecycle cases remain required for full acceptance.
