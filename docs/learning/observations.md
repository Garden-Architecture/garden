# Architectural observations

## 27 November 2026 — Product Tree as a living work model

- Classification: architectural discovery and process correction; no change to a normative standard has been approved.
- Relevant publications: Product Tree Standard v0.1, sections 9, 14–16 and 18; Garden Architecture v0.1 (internal V6.1), sections 22, 28 and 78–80.
- Situation and original understanding: the initial Product Tree v0.1 was treated as a fixed set of broad acceptance items. By checkpoint `6613852`, the acceptance review recorded none of those broad items as complete despite many independently tested increments.
- Evidence and later understanding: the owner clarified that the Product Tree should evolve as work becomes understood. The preserved v0.1 snapshot, evolved v0.2, historical acceptance review and checkpoints `367882c` and `65d9800` distinguish retrospective bounded completion from the broader unfinished outcomes. This is evidence of the planning process, not evidence that F1 or a component was complete.
- Implication and candidate clarification: maintain bounded, stable Work Item identities as understanding develops, while preserving the original obligations and evidence. The published Product Tree Standard already describes snapshots of an evolving tree; whether further guidance on retrospective work and evidence is useful remains for owner review.

## 27 November 2026 — Validator registration is not database security

- Classification: implementation deficiency and architectural ambiguity; not an approved standards change.
- Relevant publications: Ledger / Kernel Standard v0.1 (internal 24 September 2026), sections 14, 17 and 23; Garden Architecture v0.1 (internal V6.1), sections 78–80 and 83.
- Situation: an adapter initially validated Product mutations, but raw Ledger API plans bypassed it. Transactional Product graph validation (`c9f2b09`) and a durable versioned validator binding (`67592eb`) narrowed that gap.
- Evidence and limitations: actual PostgreSQL tests recorded in the local verification evidence reject malformed approved plans and missing registered validators. ADRs 0019–0020 distinguish the current service path from privileged SQL, alternative registered code and legacy unbound stores. No production-grade trust boundary has been proven.
- Implication and candidate clarification: durable validator identity, authenticated service composition, schema migration and database privileges must be considered together. Whether this deserves additional normative wording is unresolved and must be reviewed against the published standard rather than inferred from this experimental design.

## 27 November 2026 — Historical export and source positions

- Classification: implementation-specific decision and architectural ambiguity; no standards amendment is proposed as established fact.
- Relevant publications: Product Tree Standard v0.1 sections 10, 13–16; Ledger / Kernel Standard v0.1 sections 7, 8, 19 and 21; Garden Architecture v0.1 (internal V6.1) sections 28 and 79.
- Situation and prior assumption: snapshot compilation could plan an initial load but could not retrieve a historically accurate complete tree. A snapshot's capture time, Product or Tree Version and Ledger position were at risk of being conflated.
- Implementation and evidence: ADR 0021 and the PostgreSQL synthetic lifecycle test read independently identifiable Nodes, relationships and Materials at one recorded Ledger position; the export reports that position separately and does not invent a Product or Product Tree Version. The test includes a service restart.
- Learning and implication: a portable tree hierarchy alone does not express every implementation-specific relationship and Material identity; this implementation retains them in metadata. Whether interoperable exchange needs a standard identity/provenance convention requires further evidence and owner review. The implementation's incomplete Material import and disclosure controls are implementation gaps, not grounds to weaken the standard.

## 27 November 2026 — Unknown Material attributes

- Classification: implementation deficiency; no change to a published standard is proposed.
- Relevant publications: Product Tree Standard v0.1 section 10; Ledger / Kernel Standard v0.1 section 8.
- Situation and original assumption: the inherited PostgreSQL representation required every Material association to have a media type and byte size. Portable Product Tree references require a URL and title and may not supply those attributes.
- Implementation and evidence: migration 0008 and the Material import test in ADR 0022 preserve unknown media type and size as absent, while retaining known values and history. Tests use disposable PostgreSQL; existing development data was not migrated.
- Learning and implication: unknown metadata must not be represented as a known zero or invented type. The limitation was in this implementation, not evidence that the published standards should be weakened.

## 27 November 2026 — Standing authority and verifiable effects

- Classification: implementation-specific decision and architectural ambiguity; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 (internal V6.1), sections 65, 78–80 and 85; Ledger / Kernel Standard v0.1 sections 14, 16–17 and 19; Product Tree Standard v0.1 sections 9–10 and 13–16.
- Situation: individually approved synthetic software actions did not provide practical routine participation. A credential or tool name alone was insufficient to determine whether an effect remained within an owner's delegated scope.
- Evidence: ADR 0023 records synthetic Product/Job/increment-scoped grants, effect-level checks, independently started service and multi-authority restore tests. Accepted effects record actor and authority reference, policy version, People Ledger position and check time; approval, effect and later observation remain distinct. The tests use one database server and do not establish cross-server revocation atomicity or SQL privilege isolation.
- Learning and implication: a standing grant needs both durable authority and domain-specific effect constraints; recorded provenance must identify the authority actually consulted. A declared work increment and a linked evidence URL do not prove the semantic scope or truth of a change. Whether further normative guidance is needed remains for owner review; the current conservative policy and metadata envelope are implementation choices.

## 27 November 2026 — Portable identity and separately authenticated software

- Classification: architectural discovery and implementation-specific exchange choice; no standard amendment is approved.
- Relevant publications: Product Tree Standard v0.1 sections 10–16; Ledger / Kernel Standard v0.1 sections 3.1, 7–8 and 16; Garden Architecture v0.1 (internal V6.1) sections 22, 28 and 78–80.
- Situation: portable tree snapshots can contain links and Materials without prescribing a Ledger's identity envelope, while software participation must be attributable to an authenticated principal instead of a correlation identifier.
- Evidence: ADR 0022 and its synthetic PostgreSQL exchange test retained first-class relationship and Material IDs in an experimental metadata envelope and tested a separately signed software principal with owner approval; ADR 0023 adds a bounded standing-grant experiment. Unknown Material attributes remain absent rather than fabricated.
- Learning and implication: stable identity, provenance and participant authentication must remain inspectable across exchange, but the envelope is not a normative interoperability standard and synthetic shared-issuer credentials do not prove a secure operational identity system. Any proposed standard convention requires owner review and additional cross-implementation evidence.

## 27 November 2026 — Recovery and identity must preserve authority, not just data

- Classification: implementation-specific decision and architectural discovery; no standard change is proposed as established fact.
- Relevant publications: Ledger / Kernel Standard v0.1 sections 14, 16 and 19; Garden Architecture v0.1 (internal V6.1) sections 79–83 and 85.
- Situation: restoring Product history alone did not demonstrate that an authorised participant could continue to act. A shared signing secret also gave a verifying service the cryptographic ability to mint participant credentials.
- Evidence: ADRs 0023–0024 describe synthetic restoration of Product, People and Decision context, a restored signed credential binding and continued scoped action. An independently started Product service verified Ed25519 signatures with a public key and used a read-only People/Decision database login. Tests covered scope, revocation and an effect-boundary recheck.
- Learning and limits: recovery for continued participation includes legitimate authority and credential context, not just domain data. Public-key verification and separate authority-read credentials reduce specific risks but do not establish secure issuer custody, target SQL isolation, independent-server concurrency or operational backup. Those are implementation and deployment obligations; whether the publications need additional normative guidance remains for owner review.

## 27 November 2026 — Exact preauthorization is not semantic classification

- Classification: implementation-specific decision and architectural ambiguity.
- Relevant publications: Garden Architecture v0.1 (internal V6.1) sections 65 and 79; Product Tree Standard v0.1 section 9.
- Situation: arbitrary description text can alter the meaning or scope of a Work Item, so a deterministic rule cannot safely call every wording change immaterial.
- Evidence: ADR 0024 records a synthetic grant amendment that preauthorizes one exact before/after digest pair; unmatched changes and self-expansion were denied.
- Learning and implication: an exact digest can bind a known transition to recorded authority, but does not prove a person reviewed or understood the underlying words. A trustworthy review workflow remains necessary. This narrow mechanism does not establish a general architectural rule for classifying language.

## 27 November 2026 — A signed participant is not a separated developer

- Classification: implementation deficiency and architectural discovery; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 (internal V6.1) sections 9, 65, 78–83 and 85; Ledger / Kernel Standard v0.1 sections 14, 16–17 and 23.
- Situation: a separately signed synthetic software participant could act under a durable standing grant, but the development process, issuer key and database administrator credentials all remained accessible to the same macOS account.
- Evidence: ADR 0025 describes the separately provisioned `.garden-first` synthetic candidate, its actual CLI session, credential renewal and restored Product/People/Decision context. The Product process uses a privileged SQL login and its issuer key is stored under the same account; Docker administrators can inspect or change the environment. A restore assertion initially assumed the original credential ID, failed after renewal, and was corrected without deleting the failed target.
- Learning and implication: participant identity and legitimate domain authority are distinct from signing-key custody, trusted service execution, infrastructure administration and the developer's ability to modify code. File permissions and signed tokens cannot establish a boundary against an actor with access to the same issuer key or privileged persistence. Separate accountable operational trust and recovery are required; whether publication guidance should be amended remains for owner review.

## 27 November 2026 — Sandboxed participation and operational control

- Classification: implementation-specific observation and architectural discovery; no standard change is proposed.
- Relevant publications: Garden Architecture v0.1 (internal V6.1), sections 78–83 and 85; Ledger / Kernel Standard v0.1 sections 14, 16 and 23.
- Situation: the development agent's current execution sandbox can access the workspace but cannot connect to the host Docker socket or write the repository's Git index. The host still has the same macOS identity as the developer, and the synthetic issuer remains accessible within the workspace.
- Evidence: Docker returned permission denied; an attempted Git index update returned operation not permitted. The existing Garden scripts previously suppressed the Docker error and misreported an identity mismatch. Their new preflight reports unavailability and refuses provisioning before creating state; its synthetic failure test does not access a running Garden.
- Learning and implication: a sandbox can restrict a particular process, but this observation alone does not establish that a participant cannot obtain other developer or administrator access, that the owner controls issuance, or that a deployed service is immutable. Isolation must be enforced by an independently controlled boundary, including how the participant is launched and what deployment credentials it can reach.

## 27 November 2026 — Loopback is not service authentication

- Classification: architectural discovery and implementation-specific decision; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 (internal V6.1), sections 78–83 and 85; Ledger / Kernel Standard v0.1 sections 14 and 16.
- Situation: owner administration uses short-lived bearer credentials. A loopback address restricts network reach but does not by itself prove which local process owns a listening port.
- Evidence: the local-owner service now refuses to enable credential or grant administration without TLS. Isolated PostgreSQL tests use a separately started service and reject an untrusted certificate; the owner client accepts only loopback TLS with its explicitly supplied, pinned leaf certificate. These tests do not establish secure certificate delivery or host administrator isolation.
- Learning and implication: authenticated participant identity, authority and authenticated service identity are separate concerns. This implementation's certificate pin is a local choice; certificate provisioning, renewal and recovery require further operational verification and any normative changes require owner review.

## 27 November 2026 — Founding retries and projection integrity

- Classification: implementation deficiency and architectural discovery; no published standard is amended.
- Relevant publications: Ledger / Kernel Standard v0.1 sections 14, 19 and 23; Garden Architecture v0.1 (internal V6.1) sections 78–83.
- Situation: an initial founding retry checked a mutable Node projection to decide whether a manager grant already existed, despite immutable operations being the authoritative history.
- Evidence: the revised synthetic founding sequence finds the grant's creation in operations and verifies authority from reconstructed history. An isolated PostgreSQL test removes the manager projection and verifies that a retry returns the original founding and grant receipts rather than creating new facts. A separate conflict test reports already committed People facts when Product binding fails.
- Learning and implication: recovery and provisioning decisions need the same authoritative-history discipline as ordinary changes. Separate Ledger commits must report partial outcomes explicitly. This does not demonstrate repair of a corrupt projection or protected operational provisioning.

## 27 November 2026 — Onboarding facts can outlive their responses

- Classification: architectural discovery and implementation-specific decision; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 (internal V6.1), sections 78–83 and 85; Ledger / Kernel Standard v0.1 sections 14, 19 and 21.
- Situation: a local participant can lose a response after People, Decision or Product has already committed an onboarding fact. A transport failure cannot identify whether that fact exists.
- Evidence: the synthetic owner workflow persists its pending steps before sending them and reconciles known authority, approval and effect identities from their respective Ledgers. Isolated PostgreSQL tests deliberately lose grant, approval and effect responses, then verify one fact per step and a separately authorised software effect. The service-account deployment and cross-account credential handoff remain unverified.
- Learning and implication: approval, authoritative effect and later observation have distinct evidence, and uncertain outcomes need source-specific reconciliation. The local state format is an implementation choice; broader guidance or changes to published standards require owner review.

## 27 November 2026 — Service ownership includes its runtime dependencies

- Classification: implementation deficiency and architectural discovery; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 (internal V6.1), sections 78–83 and 85; Ledger / Kernel Standard v0.1 sections 14 and 23.
- Situation: the synthetic Ledger binary and private files are owned by `garden-service`, and ordinary access checks from the development account were denied. The service management script nevertheless invokes Homebrew-managed runtime tools.
- Evidence: a read-only check outside the agent sandbox, as the ordinary development macOS account without sudo, found the Homebrew `bin`, `opt` and `Cellar` directories writable by that account. ADR 0026 records the resulting restart and management exposure. No binary or account permission was changed.
- Learning and implication: protecting a service's executable and key is insufficient if an untrusted developer can replace runtime dependencies that the service later executes. Dependency provenance, promotion and execution need the same trust analysis. This observation does not claim a vulnerability in a particular external tool or protection against infrastructure administrators.

## 27 November 2026 — A recoverable copy has several authorities

- Classification: architectural learning and implementation-specific experiment; no published standard is amended.
- Situation: a usable Garden backup must carry authoritative histories, governance and the evidence needed to interpret them, without giving the service the owner's private signing key.
- Evidence: a synthetic candidate encrypts an archive to a separate owner recovery identity and signs the ciphertext and declared Ledger positions using the service identity. Tests reject changed ciphertext and an untrusted signer before decryption. Independent-server restoration and issuer-key recovery remain unverified.
- Learning and implication: backup confidentiality, source authentication, snapshot consistency, completeness of external evidence, recovery of owner authority and protection from rollback are distinct properties. Certificate algorithms, local archive layout and key storage used by this candidate are implementation choices, not normative architectural requirements.

## 27 November 2026 — Runtime inspection is not a startup test

- Classification: implementation deficiency; no published standard is amended.
- Situation: the protected runtime resource audit passed, but the first service-account restart failed because the release omitted the `lima` launcher Colima checks separately from `limactl`.
- Evidence: the actual synthetic service retained its volume and history while startup failed. An isolated invocation of Colima reproduced the missing-launcher error; providing the launcher passed that check while a fake `limactl` prevented any VM creation. An actual restart of the corrected release remains necessary.
- Learning and implication: dependency-path inspection and a successful promotion cannot establish that a service can start. End-to-end startup tests need to exercise the real process and its dependency discovery, and failures should leave authoritative data intact.

## 27 November 2026 — Independent recovery is a separate evidence claim

- Classification: architectural learning; no published standard is amended.
- Situation: a second database on the same PostgreSQL server proves useful reconstruction properties but shares the source server's failure boundary.
- Evidence: a synthetic fixture restored three Ledgers to a fresh database on a separately started PostgreSQL server, compared histories and projections and performed a new scoped participant effect. This did not use the protected operational backup or recover owner keys or external evidence.
- Learning and implication: recovery claims must name the authority, credential, evidence and infrastructure boundaries actually restored. A working independent-server fixture is evidence for those bounded properties, not for complete Garden disaster recovery.

## 27 November 2026 — Restoration is an effect with its own boundaries

- Classification: architectural learning and implementation-specific experiment; no published standard is amended.
- Situation: a service-signed encrypted synthetic backup was successfully authenticated and opened under the protected owner account. A separate restore tool is needed to exercise that exact archive without touching its source.
- Evidence: candidate extraction rejects unsafe paths, links and duplicates and pins the archive digest; an isolated restore script test uses two separate synthetic PostgreSQL servers and compares the known durable tables. The protected archive has not yet been restored by that script, and its test substitutes a fixture extractor.
- Learning and implication: verifying an encrypted artefact, safely unpacking it, creating a distinct target, comparing durable state, restoring access and continuing legitimate participation are separate claims. An owner-controlled key and the other infrastructure needed to exercise the recovery are part of the recovery boundary; a decrypted archive alone does not establish Garden continuity.

## 27 November 2026 — Recovery rehearsal must preserve source authority

- Classification: architectural learning and implementation-specific experiment; no published standard is amended.
- Situation: the owner restored an authenticated synthetic backup to a separate PostgreSQL server and reported matching durable tables and verified projections. Proving participation in that recovery target requires fresh credentials because the earlier short-lived credential has expired.
- Evidence: the new candidate keeps recovery-participant issuance state separate from the source participant state, uses a distinct service certificate for the recovered endpoint, and rejects a recovery request using the source certificate. Isolated enrollment tests verify retry and source-state preservation. A separately issued participant later read the actual recovered tree, while its credential was denied by the source; an owner-reauthorized participant later applied a scoped recovered change and reconstructed its before and after history; the source denied the recovery credential and owner-reported source Ledger positions remained at the backup positions.
- Learning and implication: restored state and a working credential issuer do not by themselves distinguish rehearsal authority from source authority. A recovery process needs a clearly identified target, independent evidence of its service identity, and changes that do not silently alter the source's operational state. Separate local files and certificates are this experiment's mechanisms, not normative standards.

## 27 November 2026 — A rejected endpoint still needs explicit reconciliation

- Classification: implementation and operational error; no published standard is amended.
- Situation: the operator was directed to the recovered foundation endpoint for a grant operation; that endpoint does not provide grant administration. The owner client retained the attempt as uncertain rather than assuming rejection.
- Evidence: pinned unauthenticated probes received 404 from the foundation grant endpoint and 401 from the Ledger grant endpoint. The foundation handler dispatches only the founding operation. A bounded synthetic retry candidate preserves the original attempt, checks the pinned prior service's foundation-only responses and uses a separately identified new attempt; isolated tests verify retries and original-state retention. The owner subsequently completed the separate retry and issued the recovery credential; the earlier attempt remains retained.
- Learning and implication: endpoint identity, authenticated authority and an operation receipt are separate facts. A generic client must not translate a transport or application error into proof that no effect occurred; this recovery procedure is limited to an independently identified foundation-only service and a known misrouted synthetic request.

## 28 November 2026 — Authentication renewal and authority are distinct

- Classification: architectural discovery and implementation-specific experiment; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 (internal V6.1), sections 78–83 and 85; Ledger / Kernel Standard v0.1 sections 14, 19 and 23.
- Situation: the synthetic recovery participant's one-hour credential and one-hour grant expired together, requiring the owner to establish both again, even though ordinary authentication and delegated authority have different lifetimes.
- Evidence: a candidate lets the owner issue a bounded, revocable People Ledger public-key binding and separate scoped grant. The participant holds its private key and signs short-lived, one-use challenges; service verification and Garden Gate recheck the binding and grant. Disposable PostgreSQL tests exercise proof use and denial after revocation. The protected recovered service later accepted an owner-enrolled participant key for a scoped effect and fresh proofs after the earlier proof lifetime, while rejecting replay and source access; live revocation and rotation remain unverified.
- Learning and implication: renewing proof of possession within an existing credential binding need not grant or extend domain authority. Key binding, proof lifetime, challenge replay protection, grant scope and revocation are separate facts. The local Ed25519 keys, process-local challenge store and bounded synthetic periods are implementation choices; owner review is required for any proposed normative standard change.


## 28 November 2026 — Proving independent restored authority

- Classification: architectural learning; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 (internal V6.1), sections 78–83 and 85; Ledger / Kernel Standard v0.1 sections 14, 19 and 23.
- Situation: restoring database tables and rebuilding projections did not alone show that a separately identified participant could legitimately continue on the recovered Garden without changing the source.
- Evidence: after owner reauthorization on the recovered target, a scoped participant applied a standing-governed Product change at position 4 and reconstructed the tree at positions 3 and 4. Its valid credential was denied by the source; the owner reported source People/Product/Decision positions still matched the backup and the recovered Work Item was absent.
- Learning and implication: recovery verification should distinguish restoration, authority reestablishment, confirmed effect, historical reconstruction and independent-source evidence. The local test does not establish off-host key recovery, recovery of external evidence or protection against privileged infrastructure administrators.

## 28 November 2026 — Recovering authority requires recovering its signing identity

- Classification: architectural discovery and implementation-specific experiment; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 (internal V6.1), sections 78–83 and 85; Ledger / Kernel Standard v0.1 sections 14, 19 and 23.
- Situation: synthetic People, Product and Decision histories were restored to an independent server, but the owner's issuer key and the key needed to decrypt its backups still resided on the original host.
- Evidence: a candidate owner-only tool encrypts those synthetic identities with an owner-chosen passphrase, verifies authenticated contents and rehearses restoration into a separate non-overwriting directory. Synthetic tests verify that the recovered issuer signs an accepted principal and reads current owner management authority backed by disposable PostgreSQL. On 29 November the owner performed the rehearsal in the protected account, including a pinned read of restored synthetic authority; independent storage has not occurred.
- Learning and implication: recoverable domain history and recoverable control of the identities needed to exercise authority are related but distinct claims. A successful local key rehearsal does not prove loss-of-host recovery, governance validity, protection from privileged administrators or resilience if the independent passphrase is lost. The local encryption format is an implementation choice, not a normative standard.

## 29 November 2026 — Snapshot comparison does not establish identity availability

- Classification: architectural learning and implementation-specific comparison; no published standard is amended.
- Relevant publications: Product Tree Standard v0.1 sections 13 and 14; Garden Architecture v0.1 (internal V6.1), sections 31 and 85.
- Situation: a migration comparison needs to preserve meanings and identities, but a participant may only have an incomplete or restricted view of a target Ledger.
- Evidence: a local comparator reports identity and parent differences for two supplied snapshots and separately compares any supplied identity/provenance transport envelopes. Tests cover omitted records, altered acceptance, unknown attributes, relationships, duplicate identities and missing or changed envelopes. No target Ledger was queried for this test.
- Learning and implication: absence from an exported snapshot does not establish that an identity is available in the authoritative Ledger; equality of claimed provenance does not authenticate that provenance. Safe initial loading needs a separately authorised, completeness-aware target conflict check and evidence of authoritative provenance. The present envelope and comparison format are implementation choices, not a portable identity standard.

## 29 November 2026 — Validation context and rule evolution

- Classification: architectural discovery and implementation-specific increment; no published standard is amended.
- Relevant publications: Ledger / Kernel Standard v0.1 sections 14, 19 and 23; Garden Architecture v0.1 sections 78–83.
- Situation: the provisioned Ledger binds a validator version, but an operation record did not explicitly state the validator used. Changing the meaning of that version in place would obscure the rules applied to past effects.
- Evidence: a generic Kernel increment records the required validator identifier on new operation receipts and history; the PostgreSQL schema leaves older records without asserted values. Isolated PostgreSQL tests exercise the bound validator and retrieve the original context through history and retry. Validator upgrades are not yet implemented.
- Learning and implication: validator identity, approval to transition rules, compatible existing state and the deployed service implementation are separate concerns. A safe transition must preserve historical validation context, check both rule sets as appropriate, and prevent an obsolete service from applying further operations after activation. A stored identifier alone is not proof of the code that ran or a defense against trusted database and service administrators. A published architectural or normative change requires owner review.

The subsequent synthetic transition candidate makes the rule change an exactly approved standalone operation, checks the pre-existing graph under both registered validators and derives the active identifier from authoritative operations. A database trigger denies an older writer that omits the active validator after transition; updated services also check the active registration before starting. Isolated PostgreSQL tests exercise a Gate with fixture approval, failed compatibility, an obsolete writer, reconstruction and restart. These are bounded implementation experiments: fixture approval is not durable governance, the trigger does not constrain privileged administrators, and an identifier does not authenticate executable code. Independent-server recovery is under test. This does not alter the published standard.

## 29 November 2026 — Product Versions and snapshot capture

- Classification: implementation-specific experiment and architectural learning; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 section 31; Product Tree Standard v0.1 sections 13–14.
- Situation: a snapshot and the Ledger position used to reconstruct it are not themselves a Product Version or Product Tree Version.
- Evidence: a separate Product validator candidate records distinct immutable Product and Product Tree Version Nodes. The synthetic Product integration test records another Product Version without recording a new Tree Version; a Tree Version points to a recorded Product Ledger basis and can be reconstructed by the export adapter. Invalid future bases, orphan Versions and version amendments are rejected. Portable tree export reports version references separately rather than changing the standard's tree hierarchy.
- Learning and implication: version publication, ordinary revisions and snapshot capture are distinct events. A recorded position provides one reconstruction coordinate, but it does not by itself describe effective time, publication policy, current-Version selection, portable Version history or the Product's implementation. These remain open; the proposed v2 node representation is not a normative standard.


## 29 November 2026 — Candidate validator identities must remain stable

- Classification: implementation correction and architectural learning; no published standard is amended.
- Relevant publications: Ledger / Kernel Standard v0.1 sections 14 and 23; Garden Architecture v0.1 sections 78–83.
- Situation: after recording candidate Product v2, a follow-up tightened its accepted recorded-position range without changing its identifier. Neither candidate had been deployed.
- Evidence: the original v2 implementation is now preserved under `garden.product.graph.v2`; the tightened rules are registered separately as `garden.product.graph.v2.1`. A test presents the same large recorded basis to both and confirms the earlier rule accepts it while the new rule rejects it.
- Learning and implication: even a small validation correction changes the meaning of a validator identity. Separate registrations and governed transition are needed for rule changes; a code release or an undeployed candidate is not evidence that the same identifier has always meant the same thing.

## 29 November 2026 — Identity existence is scoped, temporal context

- Classification: architectural learning and implementation-specific experiment; no published standard is amended.
- Relevant publications: Ledger / Kernel Standard v0.1 sections 14, 19 and 23; Product Tree Standard v0.1 sections 13–14.
- Situation: comparing two snapshots cannot determine whether an omitted identity was previously created and retired in the target Ledger; a migration audit can also disclose sensitive identity existence.
- Evidence: the synthetic Ledger now offers an explicitly scoped identity-history check. PostgreSQL tests observe a retired identity, deny ordinary credentials and return a Ledger-qualified recorded position. A participant helper rejects changes in position between batches. These tests do not query the real target.
- Learning and implication: absence is meaningful only within an authorised, identified and temporally bounded authority and its retained history. A read result is not a reservation or an approval, and a subsequent plan must still reject conflicts and stale bases. Scope naming, batch size and the present SQL implementation are implementation choices.

## 29 November 2026 — Recorded Version selection is not effective-time truth

- Classification: implementation-specific experiment and architectural learning; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 section 31; Ledger / Kernel Standard v0.1 sections 14 and 19.
- Situation: participants need to identify selected Product and Tree Versions without conflating the latest recorded selection with what was effective at another time.
- Evidence: the synthetic Product v3 validator records selections as independently identified relationships. PostgreSQL and adapter tests exercise governed creation, amendment and historical reconstruction, including rejection of duplicate, wrong-kind and cross-Product selections; see ADR 0031 and checkpoint `d307b33`.
- Learning and implication: recorded selection is a useful historical fact, but effective-time interpretation, future-effective changes and historical correction require additional contracts. The selected relationship types are implementation choices, not a change to the Product Tree Standard.

## 29 November 2026 — Material bytes and Ledger authority

- Classification: architectural discovery and implementation-specific experiment; no published standard is amended.
- Relevant publications: Ledger / Kernel Standard v0.1 sections 14 and 19; Product Tree Standard v0.1 sections 10 and 14.
- Situation: retaining a Material URL and hash does not make its referenced bytes available after a backup or restore.
- Evidence: the synthetic service separately stages hash-addressed bytes under a bounded credential scope; an exact-plan governed Material association is required before an authorised read, which verifies hash and size. Isolated tests include recovery-archive extraction and separately restored synthetic Material history and bytes. The protected Garden and actual source Materials were not changed.
- Learning and implication: blob custody, Ledger association, visibility and recovery are distinct responsibilities; staged bytes alone are not authoritative context. The local content-addressed format, size limit and dedicated credential scope are implementation choices, not a normative standard. Protected-account recovery, off-host storage, external links and authorisation granularity remain open.

## 29 November 2026 — Schema evolution and independent recovery

- Classification: implementation-specific experiment and architectural learning; no published standard is amended.
- Relevant publications: Ledger / Kernel Standard v0.1 sections 14, 19 and 23; Garden Architecture v0.1 sections 78–83 and 85.
- Situation: a release that adds authoritative history columns cannot be promoted over an existing protected synthetic installation by simply replacing its binaries. A separately restored Garden may still require the previous release and schema.
- Evidence: the candidate upgrade checks a signed encrypted backup against source positions, applies additive changes across three schemas in one transaction, blocks service startup until matching release promotion and retains older binaries for existing recovery targets. Disposable PostgreSQL tests deliberately fail a migration and check rollback; protected execution remains unverified.
- Learning and implication: backup authenticity, quiescence, atomic database migration, executable compatibility, distinct recovered authorities and post-upgrade recovery are separate claims. An upgrade marker records uncertainty rather than manufacturing rollback or success. This local sequence and its account arrangement are implementation choices, not a normative standard.

## 29 November 2026 — Owner transitions after credential expiry

- Classification: implementation-specific experiment and architectural learning; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 sections 78–83; Ledger / Kernel Standard v0.1 sections 19 and 23.
- Situation: the protected synthetic service was upgraded, but its earlier short-lived owner approval, execution and authentication credentials were not continuing authority.
- Evidence: a synthetic-only owner command creates separate bounded owner grants through the existing continuing manager, records an exact validator-transition plan, Decision approval and effect as separate facts, and reconciles lost responses. Isolated tests simulate loss at each consequential step; the protected owner action is pending.
- Learning and implication: a continuing authority must be able to establish bounded credentials and action-specific authority after earlier credentials expire. Authentication renewal, authority succession, approval and observed effect remain distinct. The fixed target and local state-file names are synthetic implementation safeguards, not architectural standards.

## 29 November 2026 — Separate authority after a validator transition

- Classification: architectural learning and implementation-specific evidence; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 sections 78–83; Ledger / Kernel Standard v0.1 sections 19 and 23.
- Situation: an upgraded source and a restored Garden have distinct legitimate participant authorities, even when the same human or software participant holds the same public key.
- Evidence: the owner-approved synthetic v1-to-v3 transition was independently read from source history. A separately bounded source grant enabled a later v3 Work Item and Material operation; each source and recovery binding was accepted only by its own Garden. Protected backup of the new Material remains pending. See `context/test-evidence.md`.
- Learning and implication: a cryptographic identity alone neither supplies authority nor proves that two Ledger instances share authority. An approval, the validator used for the transition, the validator used for a subsequent effect and the evidence bytes are independently observable facts. Synthetic service URLs, seven-day durations and binding file layout are local implementation choices.

## 29 November 2026 — Garden authority independent of participant computers

- Classification: architectural discovery and implementation-specific limitation; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 sections 78–83 and 85; Ledger / Kernel Standard v0.1 sections 14, 19 and 23.
- Situation: the owner needs to develop for an extended period without the original machine, using multiple participant computers and one independently hosted Linux authority.
- Evidence: the current protected local deployment uses macOS identities, paths, ACLs, Colima and fixed OpenSSL orchestration. Go binaries cross-compile for Linux but have not been shown to operate there. An offline Git bundle recovered the committed HEAD locally; excluded context, protected keys and Ledger authority require separate recovery evidence.
- Learning and implication: participant mobility does not require moving authority for every computer. A Garden's authoritative Ledger, legitimate authority, protected recovery and participant credentials must be independently recoverable from any particular client or host. Platform-specific custody and supervision are deployment choices; platform-neutral governance and Ledger contracts must not depend on them. Remote administration, hosting-provider privileges, single-writer continuity and private access require explicit verification.

## 29 November 2026 — Participant runtime and hosted authority

- Classification: architectural clarification and implementation gap; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 Runtime Store, Core, Coherence, Garden Gate and Trusted Connection responsibilities; Ledger / Kernel Standard v0.1 authoritative history and effect-boundary requirements.
- Situation: the owner clarified that a travel laptop is a participant with its own local Runtime Store, Core, relevant Coherence and Gate behaviour, while a separately hosted Linux Garden retains authoritative Ledgers.
- Evidence: the repository has bounded provisional staging and reconciliation, an independently sourced context assembler and Coherence contracts; it does not yet demonstrate an independently managed laptop runtime or a governed Trusted Connection to a hosted Ledger. See `context/distributed-participation-assessment.md`.
- Learning and implication: distributed participant capability and independently hosted authority are complementary. A participant can retain provisional work and locally enforce relevant policy without acquiring authority to bypass the hosted Ledger's current authorisation and validation. A tunnel is a transport choice, not by itself a Trusted Connection; comprehensive offline synchronization need not precede initial Product adoption.

## 29 November 2026 — Existing deployment separation, not a new direction

- Classification: correction of implementation interpretation; no published standard is amended.
- Relevant publications: Ledger / Kernel Standard v0.1 §§2, 5, 18 and 22; Garden Architecture v0.1 §§59, 64, 66 and 130.
- Situation: the owner corrected the earlier description of separately hosted Ledgers and participant runtimes as a new direction; the published architecture already separates those responsibilities and explicitly describes independent deployment.
- Evidence: the existing Ledger service and Runtime/Core modules are separate, while the persistent development composition, loopback-only transport and macOS-oriented protected installer impose deployment coupling. ADR 0036 records the extracted participant-side approved-plan path and verification.
- Learning and implication: physical separation realizes existing logical boundaries; it must not turn participant Runtime state into Ledger authority or replace hosted Gate and validation. A transport tunnel and a governed Trusted Connection remain different concerns.

## 29 November 2026 — Authentication is not durable Garden authority

- Classification: architectural clarification and implementation gap; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 authority and Trusted Connection responsibilities; Ledger / Kernel Standard v0.1 identity, provenance and independent authority boundaries.
- Situation: independently deployed participants need portable authentication across OS accounts, hosts and identity providers without losing historical identity or bypassing Garden Gate.
- Evidence: the current synthetic credential is a custom two-part signature with a process-local challenge; People records and effect-boundary Gate have separate tested responsibilities. ADR 0037 compares OIDC, OAuth, DPoP, mTLS and workload identity and records remaining verification.
- Learning and implication: stable Garden participant identity needs explicitly governed, historical external identity bindings; authentication, transport trust, infrastructure administration, OAuth scopes and domain authority remain distinct. Standards-based authentication can replace bespoke proof formats without replacing approvals, contextual policy or historical provenance.

## 30 November 2026 — Verified identity and preserved source are not Garden authority

- Classification: implementation deficiency, architectural clarification and implementation-specific decision; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 sections 9, 65, 78–83 and 85; Ledger / Kernel Standard v0.1 sections 14, 16–17 and 23.
- Situation: accepting a standards-based token could be mistaken for granting Garden authority, and preserving a Git/worktree/context archive could be mistaken for recovering a Garden.
- Evidence: the explicit OIDC path verified discovery, signature, token type, issuer, audience, lifetime and scope, then required exactly one governed People binding for the issuer-qualified subject. Token-supplied participant and tenant claims were ignored, token scopes were intersected with the binding's ceiling, and revocation after planning was denied at the effect boundary. Separately, the age-encrypted synthetic test preserved all refs and the exact HEAD, dirty and deleted worktree state, executable modes and explicitly selected ignored context; it rejected tampering and non-empty restore targets and left the source unchanged. Temporary allocation was verified before test execution and the same path, owner and marker were rechecked before cleanup.
- Learning and implication: authentication establishes an external identity assertion; legitimate Garden participant identity and authority remain governed historical facts subject to Gate and effect-time rechecks. Development continuity preserves the ability to resume work, not Ledger history, Materials, owner authority or recovery keys, and a private Git remote does not by itself provide complete continuity. An owner-selected off-host archive and destination-specific restore remain necessary before claiming operational protection.

## 30 November 2026 — Database readiness must exercise the intended database

- Classification: implementation deficiency, CI verification correction and implementation-specific decision; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 sections 45, 46, 134, 143 and 153; Ledger / Kernel Standard v0.1 section 23; Product Tree Work Items GA-WI-01.2.03, GA-WI-01.2.10 and GA-WI-09.1.27.
- Situation: the synthetic restore test failed on a fresh Linux runner after `pg_isready` reported success but `CREATE SCHEMA` could not connect to `garden_local_synthetic`. The local suite had not exposed the first-use timing and several provisioning scripts shared the same server-only readiness assumption.
- Evidence: an isolated PostgreSQL probe first proved the semantic gap deterministically: `pg_isready` exited 0 with "accepting connections", while both `SELECT 1` and `CREATE SCHEMA` exited 2 with `FATAL: database "garden_local_synthetic" does not exist`. All test, Compose and provisioning readiness gates now query the intended database with `SELECT 1` instead. The disposable restore and schema-upgrade tests passed locally; the complete `scripts/verify.sh` passed with 34 Python tests and two documented integration-only skips. A uniquely named, volume-free Compose project passed the corrected healthcheck and the synthetic demonstration, then removed its containers and network. The mandatory verification path now names `age` and `age-keygen`, fails with a specific message when absent, and CI installs the distribution package. The macOS Colima packaging test remains a host-specific conditional check rather than a Linux mandatory test.
- Learning and implication: server acceptance, database provisioning and schema readiness are separate states. A readiness gate that precedes SQL must query the named database, especially against the first-run temporary server used by the PostgreSQL container entrypoint. Required verification tools must fail closed when absent rather than allowing mandatory tests to skip silently; platform-specific tests should remain explicit and distinguish their conditional status from missing shared prerequisites.

## 30 November 2026 — Sender-constrained proof is a separate request-boundary claim

- Classification: implementation-specific experiment, security correction and architectural learning; no published standard is amended.
- Relevant publications: Garden Architecture v0.1 sections 9, 65 and 78–83; Ledger / Kernel Standard v0.1 sections 14, 16–17 and 23; RFC 9449.
- Situation: a verified access token still permits anyone holding the bearer value to act until expiry, and a custom challenge is not equivalent to a standards-based sender-constrained proof.
- Evidence: the opt-in DPoP path required an RFC 9449-style `dpop+jwt`, a public proof key, method and query/fragment-free URI equality, a fresh `iat`, the access-token hash, and exact equality between the proof thumbprint and the token's `cnf.jkt`. A separate PostgreSQL transaction reserved each proof identifier across independent store handles. Missing, mismatched, stale, replayed, downgraded and malformed proofs were denied. Optional HMAC nonces produced the standard API challenge. The integration suite delivered that challenge, reached the real Gate and exact approval, recorded DPoP credential provenance, denied an unapproved effect without changing history, and rejected a binding revoked after it had already authenticated.
- Learning and implication: token verification, sender possession, replay state, nonce freshness and Garden authority are independent controls. Durable replay state shared by every process is required for a distributed Ledger, while nonce state may be ephemeral if rotation behaviour is explicit. A reverse proxy can invalidate URI binding by rewriting the request, and an external provider's actual DPoP token issuance, signing-key rotation, clock monitoring and recovery remain separate interoperability evidence.

### Validity and key retrieval at participant boundaries

A verified access token must respect its own effective validity even when a general identity library permits clock leeway for a different token use. Discovery delegates key-location information as well as issuer metadata: protecting the configured issuer alone does not protect a key fetched over an insecure discovered endpoint. The Ledger boundary must enforce its transport and time policy on both discovery and key retrieval. Loopback-only synthetic exceptions are deployment choices and do not establish a general exception to authenticated transport.

### Local context and authority changes

A participant-local working set is retained context rather than a current grant of access. A prior successful read can support a clearly stale view during an outage, but an explicit subsequent denial must prevent the ordinary offline view from revealing that cached content until a fresh authorised read succeeds. Local cache partition labels help organize files; they are not authenticated identities or Garden authority. Storage controlled by one operating-system account is not an isolation boundary between participants sharing that account.

### Sender-constrained token issuance and effects

A proof checked at a Ledger cannot by itself establish that the issuer bound its access token to the same key. A complete sender-constrained interaction must join proof verification at issuance, the token's confirmation binding, a fresh request proof at the effect boundary and the Garden's own current authority and approval. Each verifier also needs replay protection appropriate to its failure and restart model; the synthetic issuer's in-memory replay state is not a reusable operational guarantee.

### Participant token lifecycle and effect uncertainty

A software participant can use a standards-based OAuth client to acquire short-lived, key-bound tokens and generate a fresh proof for each Ledger request. This proves possession and scopes protocol access; it does not create connection permission or Garden authority. A server's explicit pre-effect nonce challenge can be retried with a fresh proof, while a transport failure or a misleading challenge on a successful response must not trigger an automatic repeat of an uncertain effect. Token expiry and a reloaded client secret are separate from current Ledger authority and independently governed revocation.

### Identity-provider unavailability and participant context

- Classification: implementation deficiency and architectural learning; no standard is amended. Relevant context: Garden Architecture v0.1 sections 64 and 66 and Ledger / Kernel Standard v0.1 sections 18 and 22; GA-WI-04.1.06 and GA-WI-05.1.29.
- A participant runtime previously initialised issuer discovery before it could open its local working set. A separate-process synthetic check exposed that an unavailable identity provider could prevent the runtime from reporting retained context at all, even though it was not trying to make an authoritative change.
- Discovery now occurs at the request boundary, allowing an independently stored working set to be labeled stale when issuer or Ledger is unavailable. The hosted Ledger still requires current authentication and authority for effects. An offline view is not evidence that access or delegated authority remains current; explicit authorisation-server refusal, like Ledger denial, withholds the cached view until a new authorised read succeeds. This observation does not establish a Trusted Connection or resolve wider offline-disclosure policy.

### Governed connection checks and independent authority

- Classification: bounded implementation experiment and architectural learning; no published standard is changed. Relevant publications: Garden Architecture v0.1 sections 21, 22, 124 and 130; Ledger / Kernel Standard v0.1 sections 18 and 22. Work Items: GA-WI-08.1.02 and GA-WI-08.1.04.
- The existing Futurematic Core connection service describes Home connectors and mutable snapshots; its reviewed scope does not provide the governed participant-to-Ledger boundary required here. A synthetic implementation records a participant connection and its relationship in People history under a manager grant, with explicit purpose, whole-Ledger scope, actions and effective interval. The service resolves it after authentication and Garden Gate resolves it again before an effect, separately from domain authority and approval. The operation records the observed People history position.
- The initial attempt used a projection integrity verifier inside a read-only snapshot. That verifier intentionally replays state within a rollback savepoint and therefore requires writes. Reconstructing the particular connection, participant and relationship directly from immutable operations in one consistent read snapshot avoids relying on projections and avoids a cross-Ledger writer-lock deadlock. Synthetic tests check that corruption cannot grant permission.
- The position records what was known at the check. Independently authoritative Ledgers do not thereby gain a distributed transaction: revocation can occur after a check where separate servers have no shared lock. The whole-Ledger boundary, temporary finite-duration policy and opt-in profile are implementation choices, not a universal connection standard; finer disclosure, lifecycle governance and cross-host verification remain open.

### Connection denial is not People unavailability

- Classification: bounded implementation correction and architectural learning; no published standard is changed. Relevant publications: Garden Architecture v0.1 sections 21, 22, 64 and 66; Ledger / Kernel Standard v0.1 sections 18 and 22. Work Items: GA-WI-04.1.06, GA-WI-08.1.02 and GA-WI-08.1.04.
- Treating every connection-resolution failure as denial erased a security-relevant distinction. An explicitly absent, revoked, out-of-scope or expired connection is a policy denial. A database or authority failure means the policy result is unknown; calling it denial hides the outage and prevents a participant from safely labelling retained context as stale.
- The HTTP boundary now returns restricted denial separately from authority unavailability. The effect boundary fails closed for both, before standing or approval authority is evaluated or authorisation evidence is recorded. The participant runtime may retain a stale read-only view during an authority outage, but only an explicit restricted response withholds the cached context; neither state grants an effect.

### Identity dependencies precede connection evaluation

- Classification: implementation deficiency and architectural learning. Relevant context: Garden Architecture v0.1 sections 21, 22 and 124; Ledger / Kernel Standard v0.1 sections 16, 18 and 22; GA-WI-05.1.24 and GA-WI-08.1.02.
- Independent review of checkpoint `f064a1a` found that OIDC resolves the People identity binding before checking a Trusted Connection. A People outage therefore returned the generic authentication denial even though the later connection layer correctly distinguished outage from denial. The binding lookup also used mutable projections to select participant identity.
- The revised synthetic path distinguishes explicitly denied bindings from unavailable authentication dependencies and reconstructs binding, participant and relationship history at one recorded position. It fails closed if the projections disagree. Garden Gate rechecks credential state in a single People snapshot. This does not make independent Ledger commits atomic, and JWKS retrieval failures remain a separate distinction to verify.

### Replay classification and minimal container trust roots

- Classification: implementation defects, not changes to the standards. Relevant context: Garden Architecture v0.1 sections 21, 22 and 130; Ledger / Kernel Standard v0.1 sections 16 and 22; GA-WI-05.1.26 and GA-WI-09.1.31.
- The PostgreSQL replay store and DPoP verifier had independently defined replay errors. Both rejected reuse, but introducing an explicit unavailable response exposed that their different error identities would misclassify a database-confirmed replay as an outage. A neutral shared sentinel now preserves the distinction: a replay is denied and an unavailable replay store fails closed as unavailable. Synthetic request and PostgreSQL regressions exercise both.
- The scratch Ledger image also lacked a system certificate bundle, making HTTPS identity-provider discovery fail even for an ordinarily trusted issuer. The image now includes the pinned build-stage CA bundle; an isolated built image was inspected and its multi-certificate bundle validated. This provides default public-root trust only and is not proof of an operational provider, private CA management or cross-host deployment.

### A transaction context is not a cross-Ledger authority

- Classification: implementation defect and architectural learning; no published standard is changed. Relevant context: Ledger / Kernel Standard v0.1 sections 2, 5, 18 and 22; Garden Architecture v0.1 sections 59, 64, 66 and 130; GA-WI-02.2.07.
- During independent deployment tracing, the generic PostgreSQL context carried a transaction without its owning store. A different Ledger store could therefore borrow that transaction and query the wrong schema while ostensibly checking independent authority.
- The correction scopes transaction borrowing to the owning store, keeps another Ledger's reads on that Ledger and rejects nested cross-store atomic writes and write locks. Synthetic PostgreSQL tests exercise People checks inside a Product write context. Matching by the exact database handle is a conservative implementation choice; it is not a general Ledger identity scheme or a distributed commit protocol.

### Separate participant and Ledger compositions

- Classification: bounded integration evidence and architectural learning; no standard is changed. Relevant context: Garden Architecture v0.1 sections 59, 64, 66 and 130; Ledger / Kernel Standard v0.1 sections 2, 5, 18 and 22; GA-WI-04.1.06, GA-WI-08.1.04 and GA-WI-09.1.31.
- A disposable integration exercise now runs the actual Product Ledger and participant CLI in separately managed Compose projects, with participant working state in its own volume and authoritative state in a separate PostgreSQL fixture. DPoP, a governed connection and an exact Decision approval precede a synthetic Product change. The Ledger can be stopped and recreated while the participant retains stale context, then the participant refreshes and reconstructs the operation after restart.
- This demonstrates independent process and storage lifecycles on one Docker host. Its test issuer and Ledger use isolated loopback HTTP, and its owner and authority records are synthetic. It does not establish the HTTPS hosted profile, a cross-host Trusted Connection, external-provider recovery or operational capacity. On the reviewed development host, Docker's Linux runtime could reach its loopback-published test database but could not see host bind-mount probes; uniquely named fixture volumes avoided reliance on machine-specific mount configuration.

### Hosted security profile over synthetic HTTPS

- Classification: bounded integration evidence and implementation choice; no published standard is changed. Relevant context: Garden Architecture v0.1 sections 21, 22 and 130; Ledger / Kernel Standard v0.1 sections 16, 18 and 22; GA-WI-09.1.43.
- The separate participant and Ledger Compose exercise now uses the actual mandatory hosted security profile, a separate synthetic HTTPS issuer and distinct issuer/Ledger TLS keys. It verifies denied unauthenticated and missing-connection requests, rejection of untrusted Ledger TLS, exact approval and effect provenance, and issuer and Ledger restarts while participant context remains separately retained.
- The issuer, certificates and People/Decision context are disposable synthetic fixtures on one Docker host. This is useful evidence of service composition and trust-boundary enforcement, not proof of an operational identity provider, remote routing, independent-server recovery or distributed consistency. An initial run exposed asynchronous Docker removal of a stopped fixture issuer; cleanup now waits and retries only its own exact volume identities.

## 3 December 2026 — Participant attempts and Ledger receipts

This implementation observation concerns Runtime Store, Garden Gate and Ledger history. It leaves the published standards unchanged.

An approved plan can be interrupted after the participant records an attempt and before the request reaches the Ledger. The participant’s durable record then has the same uncertainty as an attempt whose response was lost after commit. The participant CLI reserves one dispatch in owner-only storage and needs a fresh authenticated matching Ledger receipt to report confirmation. A second CLI invocation can reconcile from history. An unavailable, denied or conflicting history read leaves the outcome unknown. This conservative behaviour preserves the authority boundary while leaving explicit recovery of an undispatched attempt open.

### Offline drafts need a Ledger-side revision check

- Classification: implementation-specific decision. Relevant publications are Garden Architecture v0.1 sections 64 and 66 and Ledger / Kernel Standard v0.1 sections 18 and 22. Work Item GA-WI-04.2.07 follows the approved-plan attempt checkpoint `5f72e00`.
- A position-consistent working session can become stale between its final authenticated read and the plan request. The reference implementation uses an explicit expected position checked in the Kernel write transaction. A further position change after planning still invalidates apply under the existing Kernel rule.
- A local draft captures one description and a fingerprint of the selected session. A changed session requires manual resolution and a new draft. An advance outside that session requires explicit review of the new source position before planning. The participant still obtains exact approval and reconciles through authenticated history. The focused tests exercise retained drafts, denial, outage, changed context and concurrent advancement. This is a bounded conservative policy for the Developer Preview. The separately composed HTTPS test at `e3274f5` also demonstrated a stale source advance, a conflicting Work Item, a lost committed response, recovery without duplicate effect and revoked identity. Automatic merge semantics and broader distributed reconciliation remain open.

### Stewardship can be re-evaluated at retained Ledger positions

- Classification: bounded implementation evidence. Relevant publications are Garden Architecture v0.1 sections 59, 64 and 66 and Ledger / Kernel Standard v0.1 sections 12–18. Work Items GA-WI-06.2.06 and GA-WI-09.2.01.
- The disposable Garden previously stopped after detecting a missing stewardship relationship. The fixture now records a separate approval for the relationship, executes through the same Runtime Store coordinator and reads a matching Ledger receipt. Coherence sees the relationship at position 2. The participant independently reconstructs the missing finding at position 1 before and after Ledger restart.
- Using a retained source position makes the earlier finding reproducible. This fixture uses separate authenticated synthetic approval and execution principals under a genesis policy requiring separation, and models work and steward nodes in its generic target Ledger. The fixture subsequently assembled authenticated target, People and Decision snapshots from independently running services and projected the finding with their recorded positions. The three-source read does not make the source positions atomic. Product and Content integration, external observations and the remaining Appendix C cases require additional fixture work.

### Observing a governed relationship effect

- Classification: bounded implementation increment. Relevant context is Garden Architecture v0.1 sections 64 and 66 and Ledger / Kernel Standard v0.1 sections 12–18. Work Items GA-WI-06.2.06 and GA-WI-09.2.01.
- The synthetic stewardship correction created a relationship, but the existing observer accepted only Node effects. The observer now verifies the exact relationship at the operation's recorded position and appends a separate Decision observation under a current observe grant. This preserves the distinction between execution and observation and does not imply an atomic cross-Ledger transaction.
- A separate freshness evaluator uses an explicitly supplied review interval and evaluation clock, preserving Decision evidence provenance and reporting restricted, unavailable or incomplete evidence without disclosing it. Integrating a governed versioned evidence record and independent external discrepancy into the complete scenario remains open.

### Landscape Mapping review candidates

- Classification: bounded implementation decision. Relevant context is Garden Architecture v0.1, Landscape Mapping section 124, and GA-WI-08.1.01–03.
- The initial inspectable mapping contract records source and target authority, identity, field meaning, read-only direction, freshness and discrepancy handling independently of connector code. Duplicate source or target identities remain ambiguous review candidates. A candidate does not activate a mapping or authorise a connection.
- This increment deliberately supports identity transformations and field correspondences only. Governance, external discovery, relationship mappings and observation sync remain to be implemented and verified before the Appendix C fixture can use the mapping.

### Provisional mapping and authoritative activation

- Classification: bounded implementation experiment. Relevant context: Garden Architecture v0.1 section 124, Ledger / Kernel Standard v0.1 sections 12–18, and GA-WI-08.1.01–03.
- The synthetic participant reads an inventory over loopback HTTP, selects only mapped fields and retains ambiguous candidates for review. It requests a mapping plan against an exact Ledger position. A missing approval is rejected without a target append. A distinct synthetic approver authorises the plan and the operator applies it through the hosted API and Gate. A later authenticated read recovers the mapping after target restart.
- This demonstrates a bounded mapping record and source identity check. The fixture's HTTP reader is synthetic and does not yet establish a governed external Trusted Connection. The plan stores candidates, not external observations, and the implementation does not yet synchronize or compare them with Garden facts.

### Independent application observations

- Classification: bounded synthetic experiment. Relevant context: Garden Architecture v0.1 section 124, and GA-WI-08.2.01 and GA-WI-09.2.01.
- A disposable application Node records one status at a target Ledger position. A separate synthetic inventory reports another status through loopback HTTP. The comparison retains both references, mapping identity and version, source identity, and an explicit fixture evaluation time. It remains a discrepancy after the separate stewardship correction and target restart.
- The external observation is retained in a participant-local fixture file. It is not yet recorded under a governed connection or integrated into a five-Ledger working set. The deterministic observation clock is separate from actual Ledger recorded time.

### Independently served evidence in the synthetic loop

- Classification: bounded synthetic experiment. Relevant context: Garden Architecture v0.1 sections 64 and 66, Ledger / Kernel Standard v0.1 sections 12–18, and GA-WI-06.2.01 and GA-WI-09.2.01.
- A separately served synthetic Content Ledger receives an exactly approved evidence-version Node through Gate. The participant reads its recorded position and evaluates freshness with a fixed fixture clock. The stale finding remains visible before and after the unrelated stewardship correction and target restart.
- The evidence record uses the generic Kernel Node representation. A separately authorised Decision-owned reference now records the approval identity and the Content evidence version and source positions. A Content-domain validator remains open, as do authenticated external connection and observation sync. The fixture clock is independent of the Ledger's actual recorded time.

### Synthetic external connection lifecycle

- Classification: bounded synthetic experiment. Relevant context: Garden Architecture v0.1 sections 21, 22 and 124, and GA-WI-08.1.02–04.
- A fixture-scoped owner creates a synthetic participant and a People-governed read-only inventory connection. The loopback inventory authenticates the participant and checks the connection's identity, purpose, action and current People history before returning a record. Missing connection and later revocation are denied. The participant-local observation records the connection identity and the People position returned by this synthetic service.
- This fixture integrates the existing People connection check with an external HTTP endpoint. Its source and bearer-token issuer are synthetic and local, and the external observation is participant-local. It does not establish remote source custody, transport, independently governed external providers or authoritative sync.

### Recording an external observation

- Classification: bounded synthetic experiment. Relevant context: Garden Architecture v0.1 sections 21, 22, 64 and 124, and GA-WI-08.2.02 and GA-WI-09.2.01.
- The participant's external inventory report is now separately planned and exactly approved as a target Ledger observation. The fixture rechecks the People connection before planning, and Gate enforces the approval at apply. An unapproved attempt leaves target history unchanged. An authenticated later read recovers the recorded source, mapping version, connection position and status, and the discrepancy persists after stewardship correction and restart.
- The connection check and target append are separate operations without a cross-Ledger transaction. This single synthetic observation does not establish safe incremental sync, source revision handling, automatic retry or enforcement of external connection revocation at the target effect boundary.

### Five independently read Ledger sources

- Classification: bounded integration experiment. Relevant context: Garden Architecture v0.1 sections 59, 64, 66 and 124, Ledger / Kernel Standard v0.1 sections 12–18, and GA-WI-04.1.02 and GA-WI-09.2.01.
- The synthetic participant now reads independently served Work-target, bound Product, People, Decision and Content sources with their recorded positions. The Product Ledger validates a governed Product, Goal, Job and Work Item tree. A generic Work target records a synthetic Organisation Goal and Application relationship. The three independent findings are present before correction; stewardship resolves while stale evidence and the external discrepancy persist after restart.
- The source reads remain independent and are not an atomic snapshot. The Work and Content fixtures use generic Nodes rather than complete domain validators. The synthetic run manifest records its revision, dirty state, fixture ID, positions, references, finding outcomes and selected checks. Full Appendix C, including recovery, model participation and incremental external sync, remains open.

### Rebuild and scripted suggestion boundary

- Classification: bounded synthetic integration evidence. Relevant context: Garden Architecture v0.1 sections 64, 66 and 130, Ledger / Kernel Standard v0.1 sections 12–18, and GA-WI-09.2.03–04.
- The target Ledger rebuilds its graph projections from history before restart. The participant then reconstructs both the historical missing stewardship and the current corrected state. A scripted inference suggestion is transformed into a proposal, planned through the target API and denied when it attempts to reuse the independently approved correction's authorisation. The target position remains unchanged.
- This simulation establishes one approval-boundary case and is labelled as scripted in the run manifest. It does not demonstrate a real model, all forbidden tool paths or complete Appendix C recovery.

### Finding transitions after unavailable context

- Classification: implementation deficiency and correction. Relevant context: Garden Architecture v0.1 sections 64 and 66, and GA-WI-06.2.02.
- The Runtime Store previously overwrote a definite stewardship finding with an indeterminate assessment. When access recovered, a later correction could be reported as a generic change instead of resolution.
- The derived projection now retains the last definite assessment for the same evaluator version while reporting the current state as indeterminate. It can recognise a later resolution without treating an outage as a resolution. Existing rows recover their latest assessment when it is definite. A previously overwritten definite assessment cannot be reconstructed from the old projection alone; historical source re-evaluation remains necessary.

### Independent synthetic database recovery

- Classification: bounded integration evidence. Relevant context: Ledger / Kernel Standard v0.1 sections 3, 6, 11, 15 and 22, and GA-WI-09.2.03.
- The synthetic Garden now creates a second disposable PostgreSQL container under a unique fixture label. It restores the target schema there, compares every authoritative operation and position, verifies projections and reads the correction receipt through a separately started recovered Ledger process. The original target remains available and its operation count is checked afterward.
- This verifies recovery of the synthetic target Ledger on another database server on the same Docker host. It does not recover the other Ledgers, issuer credentials or external-provider data, and does not establish host-loss recovery.

### Test portability: permission fixtures under a restrictive umask

- Classification: test defect and portability correction. Relevant context: GA-WI-01.2.03 verification harness and the development storage wrapper.
- `tests/test_dev_storage.py` relied on `mkdir(mode=0o755)` to build a deliberately shared directory. Under a harness umask of 077 the directory was created owner-only, so the production check correctly accepted it and the test reported a false failure. The behaviour depended on the invoking umask rather than on the storage check.
- The fixture now applies `chmod(0o755)` explicitly. The correction changes only the test fixture; the harness umask and the production owner-only storage checks are unchanged. The test was verified under both 077 and 022 umasks.

### Fixture cleanup must identify its own resources exactly

- Classification: implementation deficiency and correction. Published context: Garden Architecture v0.1 sections 64 and 66; Ledger / Kernel Standard v0.1 sections 3 and 22; Work Items GA-WI-09.2.03 and GA-WI-09.2.01.
- Situation and prior assumption: the synthetic Garden assumed its exit trap would stop its two disposable containers. On a development Mac the trap ran, but the identity filter matched any container carrying the fixture label, and a failing test and `return` inside the EXIT trap could suppress the remaining stops; the recovery container survived.
- Observed evidence: the surviving container was found by a wider label filter, then identified by exact ID, fixture label, role and its own start time before a guarded single stop. The fixture now records each container's exact `StartedAt` string, matches the full `fixture|role|started` identity with a `case` pattern, and exits 143/130/129 after cleanup on TERM/INT/HUP. `tests/test_synthetic_garden_cleanup.py` proves against a substituted Docker stub that a completed run stops exactly its two containers, leaves an unrelated labelled container untouched, and a signal stops execution. A completed real run left zero containers. A separate test portability defect used `mkdir(mode=0o755)` for a deliberately shared directory, which the harness umask (077) turned owner-only, producing a false failure; the fixture now applies `chmod(0o755)` and the test passes under umasks 077 and 022. The umask aspect is portability only; the cleanup aspect is the safety learning.
- Learned: cleanup is a safety boundary and must identify resources by exact, independently recorded identity rather than a shared prefix or a self-mutating label. Shell traps inherit `set -e` and must not end in a failing test. Test fixtures that exercise permissions must set permissions explicitly and be independent of the invoking umask.
- Proposed clarification: for disposable resources, record identity at creation, re-verify it immediately before any destructive action, remove only that exact resource, and test both completion and signal paths offline. This aligns with the owner's AGENTS.md instructions and needs no normative change.

### External observation uncertainty and reconciliation

- Classification: bounded synthetic experiment and implementation-specific decision. Published context: Garden Architecture v0.1 sections 21, 22, 64, 124 and Appendix C; Work Items GA-WI-09.2.01–.03.
- Situation and prior assumption: observations were compared for a discrepancy, but it was unclear how a newer contradictory report, an outdated delivery or a restricted/unavailable source should be represented.
- Observed evidence: reconciliation now retains the current observation on duplicate, renamed, out-of-order and same-revision conflicting reports, and fails closed on an identity substitution. A new evaluator reports a stale observation as `temporal-discrepancy`, unavailable and restricted sources as uncertainty with no evidence, and never fabricates absence. Both run inside the synthetic fixture alongside the discrepancy finding.
- Learned: source identity and revision, not arrival order, decide which observation is current; observation state is distinct from contract-mapped absence. Uncertain windows should be labelled, not resolved silently.
- Relevant: `components/registry/src/domains/landscape/reconcile.ts`, `availability.ts`, `discrepancy.ts`, `synthetic-demo.test.ts`.

## 9 December 2026 — Recovery evidence and contradictory observations

- Classification: implementation deficiency. Garden Architecture reference, Appendix C and recovery/privacy acceptance in GA-WI-09.2.03; observation reconciliation in GA-WI-09.2.01.
- Situation: a synthetic restore was described as comparing every operation, but its loop stopped before position 10,000. A restore failure could also include raw database output. The compare-only reconciliation returned the retained observation on a conflict without returning the conflicting observation.
- Evidence and implication: independent code review found the bounded loop, unredacted error and lossy result. The corrected comparison covers the entire recorded position, the error excludes command output, and the conflict result retains both inputs for an already-authorised caller. This is synthetic, same-host evidence; it does not prove operational backup privacy or recovery. Conflict persistence and access-controlled presentation remain separate work.
- Proposed clarification: distinguish a comparison result from durable reconciliation and do not infer full recovery, F1 acceptance or operational readiness from a successful fixture. No published standard is changed.

## 9 December 2026 — Participation package dependencies

- Classification: implementation deficiency; Garden Architecture §64, §66 and §130; GA-WI-09.1.23 and GA-WI-04.2.07.
- Situation: the local release was prepared before the participant adopted OAuth DPoP and named Homebrew runtime versions from a different machine. The current client imports `oauth4webapi` at startup, but the release copied only Zod; this host has different runtime versions.
- Learning and implication: a package manifest can accurately cover an incomplete dependency set. The package must be exercised in isolation, and copied runtime binaries and versions must be reviewed as a specific candidate rather than treated as a proven operational dependency chain. The release builder now includes the locked OAuth package and identifies the versions present on a development Mac. This does not establish protected installation or upstream authenticity.

## 9 December 2026 — Protected profile and backup staging

- Classification: implementation deficiency. Garden Architecture §64 and §130; GA-WI-09.1.13, GA-WI-09.1.17 and GA-WI-09.1.18.
- Situation: the local runtime auditor accepted only the synthetic profile even though an independently named architecture profile had been prepared. Backup used a fixed plaintext pending archive and removed a staging tree without checking its identity.
- Learning: a protected profile requires each dependent tool to recognise its exact state boundary. The auditor now accepts only the two explicit profile paths and their bounded promotion paths. Backup uses a unique marked private stage and checks its exact canonical path, ownership and marker before cleanup; unsuccessful work remains for review. Tests exercise rejection and a synthetic staging flow. This is not evidence of protected-account installation, independent-host recovery or secure erasure.

## 9 December 2026 — Backup staging contract mismatch

- Classification: implementation deficiency; Garden Architecture §64 and GA-WI-09.1.18.
- Situation: the shell backup was changed to a unique stage while the real sealer still accepted only the former fixed archive path. The shell staging test substituted the sealer, so it did not detect this interface mismatch. Fresh initialisation also failed to record the release revision required in an archive.
- Learning: test both sides of a security-sensitive file handoff and its actual contract. The sealer now validates the exact backup identity, canonical owner-only paths and session marker, and fresh initialisation records its revision. Tests cover rejection and the real macOS encryption implementation separately; protected-account backup and restore remain to be exercised. The synthetic database startup no longer places its generated password in the Docker command arguments.

## 9 December 2026 — Local runtime socket path limit

- Classification: implementation deficiency; Garden Architecture §130 and GA-WI-09.1.13/17.
- Situation: the protected architecture profile's 24-hex random suffix produced a Lima SSH socket path of 104 characters under `the garden-service home directory`, which Lima rejected before creating a database. The shorter synthetic prefix had not exposed this host-path limit.
- Learning: local provisioning names must account for the full platform socket path as well as uniqueness and separation. New architecture profiles use a 16-hex random suffix and check existing local profile paths before selection. The failed profile and any partially created runtime state must be retained; an existing empty service state needs an explicitly checked non-overwriting profile repair. This does not establish a portable deployment or eliminate path limits on longer home directories.

## 9 December 2026 — A credential can be narrower than a workflow

- Classification: implementation deficiency; Garden Architecture §59, §66 and §130; GA-WI-05.1.08 and GA-WI-03.2.26.
- Situation: the existing owner setup combined Product read, identity audit, planning, application and Material staging with approval and execution grants, although the immediate proposed identity audit needs only identity-audit scope. The actual owner profile also lacked its own isolated issuer-key restore test.
- Evidence and implication: the authenticated owner manager read required no durable owner credential. A new candidate confines a short-lived owner credential to Product identity audit, reconciles an uncertain issuance, and audits multiple batches at one recorded position without exposing the token in arguments. Profile-separated owner-key backup restoration and read-only recovered-key authority verification are tested against synthetic local fixtures. These are candidates, not approvals, operational issuance or proof of off-host recovery. Audit candidates and identity-existence responses themselves require disclosure protection; audit is not an identity reservation.

## 9 December 2026 — Recovery of an owner authority identity

- Classification: architectural discovery; Garden Architecture §59 and §64; GA-WI-05.1.08 and GA-WI-09.1.22.
- Situation: recovery of encrypted owner key material must demonstrate that the restored issuer can still authenticate against current governed authority, not merely that ciphertext decrypts or public fingerprints match.
- Evidence and implication: an owner-controlled isolated same-host recovery was followed by a certificate-pinned, read-only authority check with the recovered issuer; no authority effect was required. This supports the bounded recovery pathway but does not demonstrate off-host key custody, host-loss recovery or continuity if every manager grant expires. A restored key alone does not create authority.

## 9 December 2026 — Identity audit is not an import reservation

- Classification: architectural learning; Garden Architecture §64 and Product Tree mapping GA-WI-03.2.36–37.
- Situation: an owner-approved audit needed to verify a multi-batch set of proposed identities without authorising Product reads, planning, application or Material staging.
- Evidence and implication: a short-lived audit-only credential was checked against excluded scopes, used at a single recorded Product position, then revoked and disposed. Its successful absence result is an observation of retained history, including retired identities, rather than a reservation or approval of future effects. Later source changes can preserve the same identity set while changing content; both the target position and the reviewed source content must be checked again before planning.

## 9 December 2026 — Local adoption boundaries

- Classification: architectural ambiguity and implementation-specific limitation. Published context: Garden Architecture V6.1, authority and Ledger boundaries; ADRs 0026, 0033 and 0039; Product authority, Material and local recovery Work Items.
- Situation and prior assumption: a short-lived credential and an exactly reviewed synthetic Material effect were considered sufficient to describe a narrow rehearsal. The implemented `approve` and `execute` grants and the relevant credential scopes apply to Product as a whole; they do not enforce the particular intended Material or plan.
- Observation: the proposed rehearsal needs owner-held credentials, time limits, exact plan and effect checks, lifecycle reconciliation and revocation as compensating operating controls. These checks do not make the underlying authority effect-specific. A bounded, trusted-owner Developer Preview rehearsal may accept this explicitly; whether actual participants can safely receive such authority depends on their trust and intended work. No production authority claim follows.
- Proposed clarification: distinguish authority enforced by the Ledger from limits imposed by a client or procedure. Whether finer authorisation is required by a published principle, and any normative change, remains for owner review. Evidence: `cmd/garden-owner-key/setup.go`, `seed.go` and the Product grant administration and authorisation implementation; the rehearsal remains unexecuted.

- Classification: implementation-specific limitation. Published context: Garden Architecture V6.1, Materials and access boundaries; ADR 0033; Material staging and Product adoption Work Items.
- Situation and prior assumption: a Material can carry a reference, but the initial inventory included operational evidence and reference documents with different disclosure needs.
- Observation: this implementation permits a Product reader to retrieve referenced local Material bytes under Ledger-wide read authority; Material identity or metadata does not establish per-Material authorisation. External references are not automatically retrieved or backed up. A small reviewed set may be acceptable for bounded Preview participation if every Product reader may see it; actual adoption requires explicit audience, provenance and disclosure decisions or a separately protected evidence arrangement. It cannot rely on an unsupported visibility flag.
- Proposed clarification: make Material discovery, byte retrieval, external reference custody and their separate authority boundaries explicit. No standard is changed. Evidence: `internal/api/server.go`, ADR 0033 and the local adoption inventory review; no actual Material has been staged.

- Classification: implementation deficiency and architectural discovery. Published context: Garden Architecture V6.1, independent Ledgers and portable participation; ADR 0026; local deployment and recovery Work Items.
- Situation and prior assumption: two independently named Colima profiles were expected to be simultaneously usable on one host. On a development Mac they both published the same host loopback port; the architecture foundation could not connect to its intended database while the other profile was active.
- Observation: stopping only the synthetic runtime and restarting the architecture runtime restored the correct connection; the earlier startup record and both volumes were retained. Serialization is a bounded Preview workaround with service interruption, not independent operation, high availability or a change to the long-term hosting direction. Multiple Gardens on shared infrastructure require a verified isolation and collision-avoidance strategy before they can be relied on concurrently.
- Proposed clarification: deployment identity must include host-level endpoint allocation as well as profile and database identity. No published standard is changed; investigate whether the architecture should prescribe an explicit endpoint-isolation obligation. Evidence: retained a development Mac startup incident and owner-reported profile/port diagnostics in local verification records.

## 10 December 2026 — Validate the intended effect before asking for approval

- Classification: implementation deficiency and process learning; no normative change approved. Relevant publications: Product Tree Standard v0.1 section 10 and Ledger / Kernel Standard v0.1 sections 14 and 17.
- Situation: an owner approved an exact synthetic Material plan whose empty metadata did not satisfy the Product validator's requirement for a title. Plan expansion had been checked, but the resulting graph had not been exercised through the bound Product validator before approval.
- Observation and implication: the attempted effect produced no authoritative Product append, and the approval and plan remain historical facts. A disposable test against the deployed release subsequently rejected the untitled effect and committed the titled effect through actual authority checks and Gate. The failure response did not establish the precise live rejection cause. Explore previewing the same validator before approval while retaining validation at the effect boundary; this is not yet an implemented or approved architectural change.

## 10 December 2026 — Actionable rejection for an authorised participant

- Classification: implementation deficiency and open architectural question; no normative change approved. Relevant publications: Ledger / Kernel Standard v0.1 sections 14 and 17 and Garden Architecture v0.1 (internal V6.1) sections 78–80.
- Situation: an authenticated and authorised synthetic owner received a generic apply failure for a plan whose Material had no title. The participant could not distinguish validator rejection from an unavailable or uncertain operation using that response alone.
- Observation and implication: independent quiesced history was needed to establish that no effect had been appended. Consider safe, meaningful rejection information for authorised participants, while preserving privacy boundaries and explicit uncertainty when an outcome cannot be established. This observation does not authorise disclosing protected details or changing the current API in this increment.

## 11 December 2026 — Recorded instants and receipt representation

- Classification: implementation deficiency and verification learning; no normative change approved. Relevant publications: Ledger / Kernel Standard v0.1 sections 7, 8 and 21, and Garden Architecture v0.1 (internal V6.1) sections 78–80.
- Situation: a synthetic governed effect was committed, but the owner procedure compared complete JSON receipts literally and stopped before authenticated Material retrieval when the operation time was rendered with a local offset in one response and UTC in another.
- Evidence and implication: an isolated test against the deployed release and PostgreSQL reproduced the same instant with different timezone representations. The original live readback was not retained, so that reproduction does not prove every field of the live response matched. Compare the separate occurred, recorded and authorisation-check timestamps as full-precision instants; preserve exact checks for all other fields and retain uncertainty when evidence differs. This focused correction does not change architectural time semantics or infer successful recovery.

## 11 December 2026 — Bounded non-empty synthetic recovery and proof compatibility

- Classification: implementation discovery and integration deficiency; no normative change approved. Relevant publications: Ledger / Kernel Standard v0.1 sections 7, 8 and 21, and Garden Architecture v0.1 (internal V6.1) sections 78–80. Relevant Work Item: GA-WI-09.1.18.
- Observation: after a synthetic Material effect had been independently verified, a read-only owner credential authenticated the existing operation and exact bytes. A signed encrypted backup with one local Material history reference was authenticated by the owner and restored to a distinct PostgreSQL server on the same host; history, projections, identity and bytes matched. The original architecture service was restored and verified. This evidence is limited to trusted local administration and does not establish independent host or off-host recovery.
- Learning: preserving original receipt and history representations enabled semantic timestamp comparison without dropping other checks. A cloned authority procedure accidentally changed a proof-type label and rejected the unchanged independent proof; the already verified original validator was used with hash checks to reconcile that evidence without another authority write. Capability-focused fixtures must also test actual interfaces between independently maintained procedures. No published standard or broader readiness claim follows from this rehearsal.

## 11 December 2026 — Exercise the protected command boundary

- Classification: implementation deficiency and verification learning; no normative change approved. Relevant publications: Garden Architecture V6.1 authority and participant boundaries; Ledger / Kernel Standard v0.1 sections 14 and 17.
- Situation: a bounded owner planning procedure passed an integrated disposable fixture, but the first protected-account attempt could not sign its plan-only token. The fixture had called a lower-level signing function and had not exercised the actual owner CLI profile restriction.
- Evidence and implication: the attempted credential was independently reconciled and revoked without a Product plan. A dedicated plan-only signing command was then tested through the actual CLI under a disposable owner account, alongside normal and lost-response Ledger workflows. A separately authorised continuation produced a target-bound plan with independent history and hash comparison; no Product effect followed. Tests of operational procedures must cover the actual command dispatch and profile boundary, as well as the underlying implementation. A recorded plan is a planning fact, not an applied effect or an authority cutover.
