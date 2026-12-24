# Source snapshot

This corrective source-only update applies verified private source commit `c1f11de359665f3339a4a39967aa0723279a1365` to the previously published snapshot `0c9a2e394ca1078c034bf66dad70a116cfb6ab32`. That snapshot applied private source commit `0b37b19b2e316d716355d929ef835d25a3150796`, which made local ownership checks select GNU or BSD `stat` syntax explicitly, and was itself prepared from verified private source commit `e27900ea2fc604771e5a0c25a2be5e063c7bb301` against public baseline `cb8e36fb11d8b2aa2f8829c01011344d4c16a2fc`. The current correction gives the synthetic Compose fixture explicit, validated source provenance and an explicit `container-demonstration` scope without requiring Git metadata in the image or weakening the full host-coordinated backup and restoration checks. This source contains no private Git history, operational Gardens, credentials, owner journals, private context or live authority. `SOURCE_MANIFEST.sha256` lists SHA-256 digests for every snapshot file except the manifest itself.

## Public-only baseline material retained

The public repository's existing `LICENSE`, `NOTICE`, `SECURITY.md`, `THIRD_PARTY_NOTICES.md`, `AGENTS.md`, `CONTRIBUTING.md`, `docs/synthetic-demo.md`, sanitised learning/decision/provenance documentation and `docs/provenance/legacy-decision/README.md` were retained from the public baseline rather than replaced from the private working tree.

The previously published `components/browser/` tree is also retained from the public baseline because the verified private commit does not track the Browser. Its shared UI, Studio, Explorer, lockfiles, notices and documentation remain present; only stale Browser documentation links and a local verification output name were corrected. Uncommitted private candidate Browser changes are excluded. Lexend font files retain their SIL Open Font License notices in their own directory.

## Exclusions and sanitisation

Private context, candidate and internal material from the private working tree was not imported. This includes local journals, internal review and candidate documentation, candidate Garden ID and service-installer material, private configuration and operational evidence. Excluded work is not required by the included source or public verification commands.

The three historical Decision donor source copies (`docs/provenance/legacy-decision/proposal.go.txt`, `proposals.go.txt` and `resolution.go.txt`) remain excluded under the established public-source provenance arrangement; the retained README records that exclusion. Modifications to Content Ledger-derived Go files retain the required modification notices.

Local host paths and private-context references from the private tree were replaced with generic public wording. Dangling references to excluded local context documents and stale source/bundle paths were removed or clarified, including in retained public documentation. Public baseline versions of sanitised historical documents were retained where the verified commit contained only editorial differences. The public README, release notes and this provenance record were updated to reflect the verified observation capabilities and explicit limitations without importing private operational detail.

See `NOTICE`, `THIRD_PARTY_NOTICES.md` and `docs/provenance/` for source attribution and retained licence information.
