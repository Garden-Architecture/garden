# 0018: Native Product Tree foundation

Status: experimental, 27 November 2026.

The published Product Tree Standard describes a portable snapshot, not an authoritative live document. Product, Goal, Job and Work Item are represented by domain semantics for individually identifiable Nodes, with structural relationships represented by Kernel relationships. A Product Version, Product Tree Version, individual operation position and exported snapshot have distinct meanings; none is automatically invented by a Node amendment or an export.

The initial Product manifest and minimum schemas adapt Futurematic Core's Product manifest. Its additional required priority, rationale and status are not part of minimum conformance. A separate snapshot validator checks a bounded subset of the published format. The current validator intentionally accepts a narrower shape than all possible valid extensions; it is not a complete conformance or import/export implementation.

A PostgreSQL integration test creates and amends a Product-shaped graph using actual scoped genesis, durable exact-plan Decisions and Gate. That establishes only the generic substrate. The TypeScript Product adapter can submit schema-checked plans to a separate Product schema in the live service test, but direct Kernel API plans can bypass that adapter's validation. Therefore there is no authoritative Product domain enforcement, native Garden Architecture import, owner/Codex policy, or operational Product Tree cutover yet. Do not use this experimental planning path as a substitute for those controls. The existing Product Tree document remains the current planning record until a governed migration is verified.

Futurematic Core's Product Ledger includes useful manifest, graph and migration work, but also has a SQLite store, event overlay and model-oriented planning paths. Their use as another durable authority would conflict with the canonical PostgreSQL Ledger history; review and adapt bounded functionality without importing those competing persistence paths or assuming their authentication and approval semantics.
