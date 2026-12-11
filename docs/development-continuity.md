# Protected development continuity

`scripts/development-continuity.py` creates an owner-selected archive of the development state. It preserves the reachable Git history, the current worktree (including uncommitted and untracked files), and explicitly selected ignored directories such as `context/` and retained Materials. Encryption is available; an unencrypted copy is an explicit option when the owner chooses it.

It is **not** a Garden database backup, owner-key backup or portable Garden deployment. PostgreSQL, credentials, private signing keys, recovery keys and running container volumes are excluded unless an operator deliberately places a protected export in an explicitly included directory. Those exports have different recovery and authority requirements.

## What the archive contains

- A Git bundle of all local refs and the exact recorded `HEAD`.
- A checksummed inventory of every tracked and untracked worktree file, its SHA-256 and its ordinary permission bits.
- A list of tracked files deleted from the current worktree, so restoration does not silently reintroduce them.
- Every regular file under each directory passed with `--include`, grouped under `included/<directory-name>/`.
- A manifest identifying the archive format, refs, branch, inventory, included roots and known limits.

Ignored directories are not included by default. The local `context/` directory, historical Materials and any required operational recovery inputs must be selected explicitly. Symbolic links, Git submodules, special permission bits, empty untracked directories and Git LFS objects are not supported. The index staging area and Git configuration are not preserved; final worktree contents and the exact commit are.

## Prerequisites and key custody

The tool requires [age](https://age-encryption.org/) and `age-keygen`. On macOS, an operator may install it with `brew install age`; supported Linux distributions package `age` and `agekey`/`age-keygen`. Verify the installed version before relying on it for an owner archive. `scripts/verify.sh` requires both tools and fails before running other suites when either is unavailable; the GitHub verification job installs the distribution `age` package.

Generate the recipient identity outside this repository. Keep the private identity on owner-controlled encrypted media separate from the archive. Losing it makes the archive unrecoverable; copying it into the repository, `context/`, a build artefact or an unencrypted provider service defeats the protection.

```sh
mkdir -p /absolute/owner-selected/continuity-identity
age-keygen -o /absolute/owner-selected/continuity-identity/development.key
age-keygen -y /absolute/owner-selected/continuity-identity/development.key
```

Record the printed `age1...` public recipient. Store at least one copy of `development.key` on an independently held encrypted device or passphrase-protected medium. Do not place a private identity in Git, the repository, `context/`, shell history, a Compose file or a ticket.

## Create and inspect an archive

For an explicitly selected unencrypted development copy, use `--plaintext` in place of `--recipient` when creating, and in place of `--identity` when inspecting or restoring. The archive and restored files can be read by anyone with access to the destination; hashes verify accidental changes but do not authenticate an unencrypted archive. The same inventory and no-overwrite checks apply. Transfer private context only after the owner approves the selected contents and destination.

Run from the repository root. Select every required ignored directory explicitly. The output path must be outside the repository and must not already exist; the tool refuses to overwrite.

```sh
./scripts/development-continuity.py create \
  --repo . \
  --recipient 'age1...' \
  --output '/absolute/owner-selected/continuity/garden-architecture-2026-11-30.age' \
  --include context \
  --include '/absolute/owner-selected/materials' \
  --include '/absolute/owner-selected/recovery-inputs'
```

The command reads the source and does not alter tracked or untracked worktree files. An interrupted or failed capture removes the partial output. The final archive is created with owner-only permissions.

Before transferring or relying on the archive, decrypt and verify it without extracting into the source repository. `--full` prints every inventory entry and digest.

```sh
./scripts/development-continuity.py inspect \
  --archive '/absolute/owner-selected/continuity/garden-architecture-2026-11-30.age' \
  --identity '/absolute/owner-selected/continuity-identity/development.key' \
  --full
```

Check that the reported `HEAD`, branch, exact refs, deleted-worktree entries, included roots and inventory are the expected set. `refs` lists every captured ref and `ref_count` gives its total. An older archive may be retained, but never overwrite it as a shortcut.

## Restore into a new location

Restore only into a path that does not already exist. The tool decrypts and verifies the complete manifest before reserving the destination. A failed restore removes its partial destination; it never restores over an existing Garden, repository or volume.

```sh
./scripts/development-continuity.py restore \
  --archive '/absolute/owner-selected/continuity/garden-architecture-2026-11-30.age' \
  --identity '/absolute/owner-selected/continuity-identity/development.key' \
  --destination '/absolute/owner-selected/continuity/restore-2026-11-30'
```

The destination contains:

- `history.bundle` — verified Git history without live remotes or credentials.
- `worktree/` — the captured tracked and untracked files.
- `included/` — explicitly included context and Materials, kept outside the repository copy so they are not accidentally committed.
- `repository/` — a clone of the exact recorded commit with the captured worktree overlaid and recorded deletions applied. The original branch is selected when it still points at that commit; otherwise the exact commit is detached.

The restored `repository/` Git configuration is not the original. In particular, `origin` points to the local bundle rather than GitHub. Inspect the inventory and the repository before adding an owner-selected remote. Do not push, import Product context or cut over authority without the applicable owner approval.

## Verify development on the destination

Use the destination machine’s own tools, GitHub authentication, caches and Docker environment. From the restored repository root, install the registry dependencies from the lockfile before running the full suite:

```sh
npm ci --prefix components/registry
./scripts/verify.sh
```

A fresh restore excludes installed dependencies. The first verification may require access to the npm registry, Go modules and container registries. Record the archive checksum, exact HEAD, refs, selected file inventory and the verification result before promoting the restored checkout to primary development.

## Recovery responsibilities that remain separate

This package supports continuity of development and local planning context. It does not restore Garden authority. The separately governed Ledger, Material, owner-key, issuer-key and operational backup procedures remain necessary for a complete Garden recovery. Preserve the source and previous recovery targets until a destination-specific restore and legitimate participant session have been verified.

The synthetic test exercises an archive of history, committed and uncommitted worktree state, executable permissions, an explicitly included context directory, deletion reconciliation, tamper rejection and non-overwriting restore. It uses disposable data and does not prove an owner-selected off-host destination or Garden database recovery.
