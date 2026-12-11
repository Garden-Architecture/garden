# ADR 0039: Bind transaction contexts to their owning Ledger store

Status: accepted for the experimental PostgreSQL Kernel composition.

A transaction carried in a Go context was previously borrowed by any `PostgresStore`, regardless of which store opened it. When code evaluating a Product mutation requested People authority with that context, the People query could run in the Product transaction and its schema. This violates independently authoritative Ledger boundaries and can conflate unrelated facts even if the Ledgers share a PostgreSQL server.

A carried transaction now records its owning database handle. A store borrows it only when its own handle matches. Reads of another Ledger use that Ledger's own connection or read snapshot. A nested cross-store atomic command or write-lock attempt is rejected rather than suggesting distributed atomicity or waiting on a shared writer lock. Handles are deliberately compared conservatively: separately opened handles are not assumed to share a transaction, even if they happen to use the same connection string.

This protects transaction routing; it is not a distributed transaction, a stable Ledger identity contract or a guarantee that another Ledger cannot change after an authority check. Callers coordinating independently authoritative effects must continue to record separate outcomes. Tests use separately scoped PostgreSQL schemas, including a People connection read while a Product transaction is active and rejected nested cross-Ledger writes. Broader privileged-database controls and cross-server recovery remain separate work.
