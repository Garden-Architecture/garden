# Dependency and distribution review — 30 November 2026

This is an engineering inventory, not a legal opinion or a selection of an outbound licence. Private review, public redistribution and container publication have different access and rights implications; the owner must approve any push or release. The source tree remains separate from the owner's ignored context and credentials.

- Content Ledger Kernel substrate: original Apache-2.0 licence retained as `content-ledger-APACHE-2.0.txt`; source revision, dirty-source digests and modifications are recorded in `content-ledger.md`.
- Futurematic Core registry, Runtime and domain extracts: source paths, dirty-source digests and adaptations are recorded in `futurematic-components.md` and related checksum files. Existing authorisation covers private reuse; the intended repository ownership, collaborator access and redistribution rights require explicit review before transfer or invitations.
- Direct Go modules: `github.com/google/uuid`, `github.com/lib/pq`, `golang.org/x/term`, `golang.org/x/sys` and `gopkg.in/yaml.v3`; their upstream source distributions include licence files. Go module version and integrity checksums are in `go.mod` and `go.sum`. Transitive obligations and any notices must be checked for the intended distribution.
- npm lockfile metadata at review recorded 90 package entries: 70 MIT, 3 Apache-2.0, 12 MPL-2.0, 4 ISC and 1 BSD-3-Clause; the MPL entries are development/optional Lightning CSS packages. Lockfile metadata is not a substitute for checking licence texts or obligations. The participant image prunes development dependencies after compilation.
- The Go, Node and PostgreSQL base images have their own upstream licences, notices and update policies. Review those and generate a complete dependency/SBOM and notices for any published binary or image.

The owner has not selected an outbound project licence. Missing licence and unresolved third-party redistribution questions are not evidence that public distribution is permitted. Do not represent this inventory as a completed legal review.

Update 2 December 2026: participant-side OAuth and DPoP support adds the directly pinned `oauth4webapi` 3.8.8 package; its package metadata identifies an MIT licence. The older counts above are the 30 November snapshot and do not include this package. Review the upstream licence text and all redistribution notices before any public release.
