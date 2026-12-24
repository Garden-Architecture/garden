#!/bin/sh
set -eu
stat_uid() {
 if stat --version >/dev/null 2>&1; then
  stat -c '%u' "$1"
 else
  stat -f '%u' "$1"
 fi
}
# Build a reviewable local candidate only. This neither installs nor starts it.
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
[ "$(uname -s)" = Darwin ] || { echo 'A macOS host is required.' >&2; exit 1; }
[ -z "$(git status --porcelain --untracked-files=normal)" ] || { echo 'Commit or otherwise resolve the working tree before packaging.' >&2; exit 1; }
revision=$(git rev-parse --verify HEAD)
case "$revision" in ''|*[!0-9a-f]*) echo 'Invalid source revision.' >&2; exit 1;; esac
umask 077
output="$root/.garden-releases"
[ ! -L "$output" ] || { echo 'Release directory must not be a symlink.' >&2; exit 1; }
mkdir -p "$output"
[ "$(stat_uid "$output")" = "$(id -u)" ] || { echo 'Release directory must be owned by the current user.' >&2; exit 1; }
temp=$(mktemp -d "${TMPDIR:-/tmp}/garden-release.XXXXXXXX")
marker=$(openssl rand -hex 32)
printf '%s\n' "$marker" > "$temp/.garden-release-session"
# Retain the staging directory for owner inspection. The build never removes
# temporary paths: cleanup requires a separate, identity-checked procedure.
mkdir "$temp/bundle" "$temp/bundle/bin" "$temp/bundle/migrations" "$temp/bundle/runtime" "$temp/bundle/runtime/bin" "$temp/bundle/runtime/share" "$temp/bundle/runtime/licenses" "$temp/bundle/client" "$temp/bundle/client/node_modules" "$temp/bundle/migration-tools"
npm run build --prefix components/registry
cp -R components/registry/dist "$temp/bundle/client/dist"
cp -R components/registry/node_modules/zod "$temp/bundle/client/node_modules/zod"
cp -R components/registry/node_modules/oauth4webapi "$temp/bundle/client/node_modules/oauth4webapi"
printf '%s\n' '{"type":"module"}' > "$temp/bundle/client/package.json"
cp scripts/preview_product_tree_import.py scripts/audit_migration_context.py scripts/compare_product_snapshots.py scripts/validate_product_tree.py scripts/reconcile_initial_intents.py "$temp/bundle/migration-tools/"
for item in garden-owner-key garden-service-tls garden-runtime-audit garden-foundation garden-ledger garden-backup garden-recovery-extract garden-recovery-check garden-participant-key; do
 CGO_ENABLED=0 go build -buildvcs=false -trimpath -o "$temp/bundle/bin/$item" "./cmd/$item"
done
cp migrations/*.sql "$temp/bundle/migrations/"
cp scripts/garden-service-local.sh "$temp/bundle/garden-service-local.sh"
cp scripts/garden-synthetic-restore.sh "$temp/bundle/garden-synthetic-restore.sh"
cp scripts/garden-synthetic-recovered-service.sh "$temp/bundle/garden-synthetic-recovered-service.sh"
# Copy the actual local tools and Lima resources into the reviewable candidate.
# They are dependencies, not authoritative domain context. Exact source hashes
# are included in the release manifest and their licenses travel with them.
colima_root=/opt/homebrew/Cellar/colima/0.10.3
docker_root=/opt/homebrew/Cellar/docker/29.10.1
lima_root=/opt/homebrew/Cellar/lima/2.3.0
cp "$colima_root/bin/colima" "$temp/bundle/runtime/bin/colima"
cp "$docker_root/bin/docker" "$temp/bundle/runtime/bin/docker"
cp "$lima_root/bin/limactl" "$temp/bundle/runtime/bin/limactl"
cp "$lima_root/bin/lima" "$temp/bundle/runtime/bin/lima"
cp -R "$lima_root/share/lima" "$temp/bundle/runtime/share/lima"
cp "$colima_root/LICENSE" "$temp/bundle/runtime/licenses/colima.txt"
cp "$docker_root/LICENSE" "$temp/bundle/runtime/licenses/docker.txt"
cp "$lima_root/LICENSE" "$temp/bundle/runtime/licenses/lima.txt"
module_cache=$(go env GOMODCACHE)
cp "$module_cache/github.com/google/uuid@v1.6.0/LICENSE" "$temp/bundle/runtime/licenses/go-uuid.txt"
cp "$module_cache/github.com/lib/pq@v1.10.9/LICENSE.md" "$temp/bundle/runtime/licenses/go-pq.txt"
cp "$module_cache/gopkg.in/yaml.v3@v3.0.1/LICENSE" "$temp/bundle/runtime/licenses/go-yaml.txt"
cp "$module_cache/golang.org/x/term@v0.27.0/LICENSE" "$temp/bundle/runtime/licenses/go-x-term.txt"
cp "$module_cache/golang.org/x/sys@v0.28.0/LICENSE" "$temp/bundle/runtime/licenses/go-x-sys.txt"
printf '%s\n' 'Local Homebrew source: Colima 0.10.3 (MIT), Docker CLI 29.10.1 (Apache-2.0), Lima 2.3.0 (Apache-2.0). Go module licenses for uuid, pq, yaml, x/term and x/sys are included. The release manifest records copied file hashes. Owner approval of this candidate does not independently attest upstream authenticity.' > "$temp/bundle/runtime/ORIGIN.txt"
printf '%s\n' "$revision" > "$temp/bundle/source-revision"
go version > "$temp/bundle/go-version"
(cd "$temp/bundle" && { find bin migrations runtime client migration-tools -type f -print; printf '%s\n' garden-service-local.sh garden-synthetic-restore.sh garden-synthetic-recovered-service.sh source-revision go-version; } | LC_ALL=C sort | while IFS= read -r file; do shasum -a 256 "$file"; done) > "$temp/bundle/contents.sha256"
suffix=$(openssl rand -hex 8)
archive="$output/garden-local-$revision-$suffix.tar.gz"
(set -C; tar -C "$temp/bundle" -czf - . > "$archive") || { echo 'Package creation failed; partial file retained.' >&2; exit 1; }
digest=$(shasum -a 256 "$archive" | awk '{print $1}')
printf 'Local candidate: %s\nSource revision: %s\nSHA-256: %s\n' "$archive" "$revision" "$digest"
printf 'Private staging retained: %s\n' "$temp"
echo 'Candidate only: not installed, approved, provisioned or suitable for real Product context.'
