# 0001: Preserve independent authority while selecting the Kernel

Status: provisional, 26 November 2026.

The new repository must not import a whole donor or make a competing authority. The Futurematic Core Go ledger examined in discovery uses SQLite; the Content Ledger donor uses PostgreSQL and includes domain-specific services. Neither observation establishes conformance or justifies selecting a base. Compare generic mechanics, identities, migrations and tests against both standards, and document extraction boundaries, licences and provenance before copying any implementation. PostgreSQL must be tested as an actual integration boundary; an in-memory or SQLite test cannot replace it. The intended outbound licence remains an owner decision.
