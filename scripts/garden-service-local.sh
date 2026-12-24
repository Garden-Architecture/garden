#!/bin/sh
set -eu
stat_uid() {
 if stat --version >/dev/null 2>&1; then
  stat -c '%u' "$1"
 else
  stat -f '%u' "$1"
 fi
}
# Explicitly separated local installations; no command removes state.
account=$(id -un)
[ "$account" = garden-service ] || { echo 'Run directly as garden-service.' >&2; exit 1; }
uid=$(id -u); home=${HOME:?HOME required}
[ -d "$home" ] && [ "$(stat_uid "$home")" = "$uid" ] || { echo 'The service home is unavailable or not owned by this account.' >&2; exit 1; }
bundle=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case "${GARDEN_LOCAL_PROFILE:-synthetic}" in
 synthetic) state="$home/.garden-operational-synthetic"; db_name=garden_local_synthetic; tenant=garden.synthetic; issuer=local-synthetic-issuer; audience=garden-local-synthetic; tls_dir="$home/.garden-service-tls"; tls_init=init; prefix=gardenop; label=garden.synthetic.profile; foundation_profile=synthetic ;;
 architecture-local) state="$home/.garden-operational-architecture"; db_name=garden_architecture_local; tenant=garden.architecture; issuer=local-architecture-issuer; audience=garden-local-architecture; tls_dir="$home/.garden-architecture-service-tls"; tls_init=architecture-init; prefix=gardenarch; label=garden.architecture.profile; foundation_profile=architecture-local ;;
 *) echo 'Unknown local Garden profile.' >&2; exit 1 ;;
esac
command=${1:-}
unset DOCKER_HOST DOCKER_CONTEXT COLIMA_HOME LIMA_HOME LIMACTL LIMA_INSTANCE LIMA_SHELL LIMA_WORKDIR
unset DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH DYLD_INSERT_LIBRARIES
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
export DOCKER_CONFIG="$home/.garden-operational-docker"
umask 077
# BEGIN BACKUP STAGE CLEANUP
cleanup_backup_stage() {
 cleanup_root=$1; cleanup_stage=$2; cleanup_marker=$3
 case "$cleanup_marker" in ''|*[!0-9a-f]*) return 1;; esac
 [ "${#cleanup_marker}" -eq 24 ] || return 1
 [ "$cleanup_stage" = "$cleanup_root/backup-stage-$cleanup_marker" ] || return 1
 [ -d "$cleanup_root" ] && [ ! -L "$cleanup_root" ] && [ -d "$cleanup_stage" ] && [ ! -L "$cleanup_stage" ] || return 1
 [ "$(CDPATH= cd -- "$cleanup_root" && pwd -P)" = "$cleanup_root" ] || return 1
 [ "$(CDPATH= cd -- "$cleanup_stage" && pwd -P)" = "$cleanup_stage" ] || return 1
 [ "$(stat_uid "$cleanup_root")" = "$(id -u)" ] && [ "$(stat_uid "$cleanup_stage")" = "$(id -u)" ] || return 1
 [ -f "$cleanup_stage/.session-marker" ] && [ ! -L "$cleanup_stage/.session-marker" ] || return 1
 [ "$(stat_uid "$cleanup_stage/.session-marker")" = "$(id -u)" ] && [ "$(cat "$cleanup_stage/.session-marker")" = "$cleanup_marker" ] || return 1
 rm -rf -- "$cleanup_stage"
}
# END BACKUP STAGE CLEANUP
verify_bundle() {
 [ -x "$bundle/bin/garden-owner-key" ] && [ -x "$bundle/bin/garden-foundation" ] && [ -x "$bundle/bin/garden-ledger" ] && [ -x "$bundle/bin/garden-backup" ] && [ -x "$bundle/bin/garden-recovery-extract" ] && [ -x "$bundle/bin/garden-recovery-check" ] && [ -f "$bundle/garden-synthetic-restore.sh" ] && [ -f "$bundle/garden-synthetic-recovered-service.sh" ] && [ -x "$bundle/bin/garden-service-tls" ] && [ -x "$bundle/bin/garden-runtime-audit" ] && [ -x "$bundle/runtime/bin/colima" ] && [ -x "$bundle/runtime/bin/docker" ] && [ -x "$bundle/runtime/bin/limactl" ] && [ -x "$bundle/runtime/bin/lima" ] && [ -d "$bundle/runtime/share/lima" ] && [ -d "$bundle/migrations" ] || { echo 'Incomplete release bundle.' >&2; exit 1; }
 [ -f "$bundle/contents.sha256" ] && [ ! -L "$bundle/contents.sha256" ] || { echo 'Release manifest unavailable.' >&2; exit 1; }
 if ! awk 'NF != 2 || $1 !~ /^[0-9a-f]+$/ || length($1) != 64 || $2 ~ /^\// || $2 ~ /(^|\/)\.\.(\/|$)/ {bad=1} END {exit bad}' "$bundle/contents.sha256"; then echo 'Unsafe release manifest.' >&2; exit 1; fi
 [ -d "$bundle/client" ] && [ -d "$bundle/migration-tools" ] || { echo 'Participant and migration tools unavailable.' >&2; exit 1; }
 [ -z "$(find "$bundle/bin" "$bundle/migrations" "$bundle/runtime" "$bundle/client" "$bundle/migration-tools" -type l -print)" ] && [ ! -L "$bundle/garden-service-local.sh" ] && [ ! -L "$bundle/garden-synthetic-restore.sh" ] && [ ! -L "$bundle/garden-synthetic-recovered-service.sh" ] && [ ! -L "$bundle/source-revision" ] && [ ! -L "$bundle/go-version" ] || { echo 'Release symlinks are not permitted.' >&2; exit 1; }
 expected=$(cd "$bundle" && { find bin migrations runtime client migration-tools -type f -print; printf '%s\n' garden-service-local.sh garden-synthetic-restore.sh garden-synthetic-recovered-service.sh source-revision go-version; } | LC_ALL=C sort)
 listed=$(awk '{print $2}' "$bundle/contents.sha256" | LC_ALL=C sort)
 [ "$expected" = "$listed" ] || { echo 'Release manifest does not cover the complete bundle.' >&2; exit 1; }
 (cd "$bundle" && shasum -a 256 -c contents.sha256 >/dev/null) || { echo 'Release verification failed; nothing installed.' >&2; exit 1; }
}
if [ "$command" = init ]; then
 [ "$#" = 2 ] && [ -f "$2" ] && [ ! -L "$2" ] || { echo 'Provide the owner public-key file.' >&2; exit 1; }
 [ ! -e "$state" ] || { echo 'Existing service state retained; refusing to overwrite.' >&2; exit 1; }
 verify_bundle
 size=$(wc -c < "$2" | tr -d ' '); case "$size" in ''|*[!0-9]*) echo 'Invalid owner public key file.' >&2; exit 1;; esac
 [ "$size" -le 256 ] || { echo 'Owner public key file is too large.' >&2; exit 1; }
 public=$(tr -d '\r\n' < "$2"); case "$public" in ''|*[!A-Za-z0-9+/=]*) echo 'Invalid owner public key.' >&2; exit 1;; esac
 [ "${#public}" -eq 44 ] || { echo 'Invalid owner public key length.' >&2; exit 1; }
 mkdir "$state" "$state/bin" "$state/migrations"
 cp "$bundle"/bin/garden-foundation "$bundle"/bin/garden-ledger "$bundle"/bin/garden-backup "$bundle"/bin/garden-recovery-extract "$bundle"/bin/garden-recovery-check "$bundle"/bin/garden-service-tls "$bundle"/bin/garden-runtime-audit "$state/bin/"
 cp "$bundle"/migrations/*.sql "$state/migrations/"
 cp -R "$bundle/runtime" "$state/runtime"
 "$state/bin/garden-runtime-audit" "$state/runtime" >/dev/null || { echo 'Protected runtime verification failed; state retained.' >&2; exit 1; }
 revision=$(cat "$bundle/source-revision"); case "$revision" in ''|*[!0-9a-f]*) echo 'Invalid release revision.' >&2; exit 1;; esac
 (set -C; printf '%s\n' "$revision" > "$state/active-revision")
 printf '%s\n' "$public" > "$state/owner-public"
 # The longer architecture prefix must fit Lima's Unix-domain socket path
 # under the service home. Keep a random identity and reject any collision.
 if [ "$foundation_profile" = architecture-local ]; then random=$(openssl rand -hex 8); else random=$(openssl rand -hex 12); fi
 case "$random" in ''|*[!0-9a-f]*) echo 'Invalid service profile identity; state retained.' >&2; exit 1;; esac
 [ ! -e "$home/.colima/$prefix-$random" ] && [ ! -L "$home/.colima/$prefix-$random" ] && [ ! -e "$home/.colima/_lima/colima-$prefix-$random" ] && [ ! -L "$home/.colima/_lima/colima-$prefix-$random" ] || { echo 'Service profile identity already exists; state retained.' >&2; exit 1; }
 printf '%s-%s\n' "$prefix" "$random" > "$state/profile"
 for name in foundation product reader admin decision; do openssl rand -hex 24 > "$state/password-$name"; done
 "$state/bin/garden-service-tls" "$tls_init"
 printf '%s\n' "$random" > "$state/initialized"
 echo 'Synthetic service state prepared. No database or Garden has been created.'; exit 0
fi
[ -f "$state/initialized" ] && [ -f "$state/profile" ] && [ -f "$state/owner-public" ] || { echo 'Synthetic service state is not initialized.' >&2; exit 1; }
profile=$(cat "$state/profile"); case "$profile" in "$prefix"-*) suffix=${profile#"$prefix"-};; *) echo 'Invalid service profile.' >&2; exit 1;; esac
case "$suffix" in ''|*[!0-9a-f]*) echo 'Invalid service profile.' >&2; exit 1;; esac
socket="$home/.colima/$profile/docker.sock"
if [ -d "$state/runtime/bin" ]; then PATH="$state/runtime/bin:/usr/bin:/bin:/usr/sbin:/sbin"; export PATH; fi
docker_local() { docker --host "unix://$socket" "$@"; }
require_recoveries_stopped() {
 for pidfile in "$state"/recovery-*/foundation.pid "$state"/recovery-*/ledger.pid; do
  [ ! -f "$pidfile" ] || { echo 'Stop recovered synthetic service processes first.' >&2; exit 1; }
 done
}
start_runtime() {
 [ -x "$state/bin/garden-runtime-audit" ] && [ -d "$state/runtime" ] || { echo 'Protected runtime is unavailable; promotion required.' >&2; exit 1; }
 "$state/bin/garden-runtime-audit" "$state/runtime" >/dev/null
 if ! colima status "$profile" >/dev/null 2>&1; then
  colima start "$profile" --activate=false --ssh-config=false --cpus 2 --memory 2 --disk 10
 fi
 docker_local version --format '{{.Server.Version}}' >/dev/null
}
case "$command" in
 schema-upgrade)
  [ "$foundation_profile" = synthetic ] || { echo "Operational upgrade not yet supported." >&2; exit 1; }
  [ "$#" = 2 ] || { echo 'Provide the signed synthetic backup ID.' >&2; exit 1; }
  [ -f "$state/migrated" ] && [ -f "$state/database" ] || { echo 'Synthetic database has not been initialized.' >&2; exit 1; }
  [ ! -f "$state/foundation.pid" ] && [ ! -f "$state/ledger.pid" ] || { echo 'Stop the source services before schema upgrade.' >&2; exit 1; }
  require_recoveries_stopped
  [ ! -e "$state/schema-upgrade-in-progress" ] && [ ! -e "$state/schema-promotion-required" ] && [ ! -e "$state/promotion-in-progress" ] || { echo 'An earlier upgrade or promotion needs review.' >&2; exit 1; }
  verify_bundle
  [ "$(find "$state/migrations" -type f -name '*.sql' | wc -l | tr -d ' ')" = 9 ] && [ "$(find "$bundle/migrations" -type f -name '*.sql' | wc -l | tr -d ' ')" = 13 ] || { echo 'Unexpected migration history; refusing upgrade.' >&2; exit 1; }
  for current in "$state"/migrations/*.sql; do
   name=${current##*/}; [ -f "$bundle/migrations/$name" ] && [ "$(shasum -a 256 "$current" | awk '{print $1}')" = "$(shasum -a 256 "$bundle/migrations/$name" | awk '{print $1}')" ] || { echo 'Existing migration differs; refusing upgrade.' >&2; exit 1; }
  done
  for name in 0010_operation_validator_context.sql 0011_validator_transition_guard.sql 0012_initial_validator_guard.sql 0013_dpop_replay.sql; do
   [ -f "$bundle/migrations/$name" ] && [ ! -e "$state/migrations/$name" ] || { echo 'Upgrade migration unavailable or already present.' >&2; exit 1; }
  done
  colima status "$profile" >/dev/null 2>&1 || { echo 'Start the synthetic database before upgrade.' >&2; exit 1; }
  "$state/bin/garden-runtime-audit" "$state/runtime" >/dev/null
  database=$(cat "$state/database"); case "$database" in ''|*[!0-9a-f]*) exit 1;; esac
  [ "$(docker_local inspect --format "{{ index .Config.Labels \"$label\" }}" "$database")" = "$profile" ] && [ "$(docker_local inspect --format '{{.State.Running}}' "$database")" = true ] || { echo 'Synthetic source database unavailable.' >&2; exit 1; }
  head_for() { docker_local exec "$database" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d ${db_name} -At -c "SELECT COALESCE(max(seq),0) FROM $1.operations"; }
  people=$(head_for garden_people); product=$(head_for garden_product); decision=$(head_for garden_decision)
  for value in "$people" "$product" "$decision"; do case "$value" in ''|*[!0-9]*) echo 'Ledger position unavailable.' >&2; exit 1;; esac; done
  "$bundle/bin/garden-backup" verify-upgrade "$2" "$people" "$product" "$decision"
  # Each existing recovery retains its old service binaries; its schema is not changed here.
  for root in "$state"/recovery-*; do
   [ -d "$root" ] && [ -f "$root/target-container" ] || continue
   [ ! -L "$root" ] && [ ! -L "$root/pinned-bin" ] || { echo 'Recovery pin is unsafe; review before upgrade.' >&2; exit 1; }
   if [ ! -e "$root/pinned-bin" ]; then
    mkdir "$root/pinned-bin"
    cp "$state/bin/garden-foundation" "$state/bin/garden-ledger" "$root/pinned-bin/"
   fi
   for executable in garden-foundation garden-ledger; do
    [ -f "$root/pinned-bin/$executable" ] && [ ! -L "$root/pinned-bin/$executable" ] && [ "$(shasum -a 256 "$root/pinned-bin/$executable" | awk '{print $1}')" = "$(shasum -a 256 "$state/bin/$executable" | awk '{print $1}')" ] || { echo 'Recovery service pin differs or is incomplete; review before upgrade.' >&2; exit 1; }
   done
  done
  revision=$(cat "$bundle/source-revision"); case "$revision" in ''|*[!0-9a-f]*) exit 1;; esac
  (set -C; printf '%s\n' "$revision" > "$state/schema-upgrade-in-progress") || exit 1
  { printf 'BEGIN;\n'; for schema in garden_people garden_product garden_decision; do printf 'SET LOCAL search_path TO %s;\n' "$schema"; cat "$bundle/migrations/0010_operation_validator_context.sql" "$bundle/migrations/0011_validator_transition_guard.sql" "$bundle/migrations/0012_initial_validator_guard.sql" "$bundle/migrations/0013_dpop_replay.sql"; done; printf 'COMMIT;\n'; } | docker_local exec -i "$database" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d ${db_name} >/dev/null || { echo 'Schema upgrade failed or is uncertain; marker and state retained for review.' >&2; exit 1; }
  cp "$bundle/migrations/0010_operation_validator_context.sql" "$bundle/migrations/0011_validator_transition_guard.sql" "$bundle/migrations/0012_initial_validator_guard.sql" "$bundle/migrations/0013_dpop_replay.sql" "$state/migrations/"
  (set -C; printf '%s\n' "$revision" > "$state/schema-promotion-required") || { echo 'Schema committed but promotion marker unavailable; state retained.' >&2; exit 1; }
  rm "$state/schema-upgrade-in-progress"
  echo 'Synthetic schema upgraded; stop the database and promote this exact release before starting services.';;
 promote)
  [ ! -f "$state/foundation.pid" ] && [ ! -f "$state/ledger.pid" ] || { echo 'Stop the recorded service processes before promotion.' >&2; exit 1; }
  require_recoveries_stopped
  [ ! -e "$state/promotion-in-progress" ] || { echo 'An earlier promotion needs review; state retained.' >&2; exit 1; }
  verify_bundle
  if [ -f "$state/schema-promotion-required" ]; then [ "$(cat "$state/schema-promotion-required")" = "$(cat "$bundle/source-revision")" ] || { echo 'Schema requires a different release.' >&2; exit 1; }; fi
  [ ! -e "$state/schema-upgrade-in-progress" ] || { echo 'Schema upgrade needs review.' >&2; exit 1; }
  current=$(cd "$state/migrations" && for f in *.sql; do shasum -a 256 "$f"; done)
  candidate=$(cd "$bundle/migrations" && for f in *.sql; do shasum -a 256 "$f"; done)
  [ "$current" = "$candidate" ] || { echo 'Migration changes require a separate reviewed upgrade.' >&2; exit 1; }
  suffix=$(openssl rand -hex 12); case "$suffix" in ''|*[!0-9a-f]*) exit 1;; esac
  mkdir -p "$state/releases"
  next="$state/releases/next-$suffix"; previous="$state/releases/previous-$suffix"
  [ ! -e "$next" ] && [ ! -e "$previous" ] || { echo 'Release destination exists; refusing to overwrite.' >&2; exit 1; }
  mkdir "$next" "$next/bin"
  cp "$bundle"/bin/garden-foundation "$bundle"/bin/garden-ledger "$bundle"/bin/garden-backup "$bundle"/bin/garden-recovery-extract "$bundle"/bin/garden-recovery-check "$bundle"/bin/garden-service-tls "$bundle"/bin/garden-runtime-audit "$next/bin/"
  cp -R "$bundle/runtime" "$next/runtime"
  for item in garden-foundation garden-ledger garden-backup garden-recovery-extract garden-recovery-check garden-service-tls garden-runtime-audit; do
   [ "$(shasum -a 256 "$bundle/bin/$item" | awk '{print $1}')" = "$(shasum -a 256 "$next/bin/$item" | awk '{print $1}')" ] || { echo 'Release copy verification failed; retained for review.' >&2; exit 1; }
  done
  (cd "$bundle" && find runtime -type f -print | LC_ALL=C sort | while IFS= read -r file; do shasum -a 256 "$file"; done) > "$next/runtime-source.sha256"
  (cd "$next" && shasum -a 256 -c runtime-source.sha256 >/dev/null) || { echo 'Runtime copy verification failed; retained for review.' >&2; exit 1; }
  "$next/bin/garden-runtime-audit" "$next/runtime" >/dev/null || { echo 'Protected runtime verification failed; candidate retained.' >&2; exit 1; }
  if PATH="$next/runtime/bin:/usr/bin:/bin:/usr/sbin:/sbin" colima status "$profile" >/dev/null 2>&1; then echo 'Stop the synthetic database runtime before promotion; candidate retained.' >&2; exit 1; fi
  (set -C; printf '%s\n' "$suffix" > "$state/promotion-in-progress") || { echo 'Promotion marker unavailable.' >&2; exit 1; }
  mkdir "$previous"
  mv "$state/bin" "$previous/bin"
  if [ -d "$state/runtime" ]; then mv "$state/runtime" "$previous/runtime"; fi
  mv "$next/bin" "$state/bin"
  mv "$next/runtime" "$state/runtime"
  printf '%s\n' "$(cat "$bundle/source-revision")" > "$state/active-revision"
  [ ! -f "$state/schema-promotion-required" ] || rm "$state/schema-promotion-required"
  rm "$state/promotion-in-progress"
  echo 'Synthetic service release promoted; prior binaries retained.';;
 import-recovery-certificate)
  [ "$#" = 3 ] && [ -f "$2" ] && [ ! -L "$2" ] || { echo 'Provide the public recovery certificate and its owner-confirmed fingerprint.' >&2; exit 1; }
  fingerprint=$3; case "$fingerprint" in ''|*[!0-9a-f]*) echo 'Invalid recovery fingerprint.' >&2; exit 1;; esac
  [ "${#fingerprint}" -eq 64 ] || { echo 'Invalid recovery fingerprint.' >&2; exit 1; }
  [ ! -e "$state/recovery.crt" ] && [ ! -e "$state/recovery-fingerprint" ] || { echo 'Recovery identity already exists; refusing to replace it.' >&2; exit 1; }
  suffix=$(openssl rand -hex 12); candidate="$state/recovery-candidate-$suffix.crt"; der="$state/recovery-candidate-$suffix.der"
  (set -C; cat "$2" > "$candidate") || { echo 'Recovery certificate copy failed; state retained.' >&2; exit 1; }
  /usr/bin/openssl x509 -in "$candidate" -outform DER -out "$der" || { echo 'Invalid recovery certificate; candidate retained.' >&2; exit 1; }
  actual=$(shasum -a 256 "$der" | awk '{print $1}')
  [ "$actual" = "$fingerprint" ] || { echo 'Recovery certificate fingerprint mismatch; candidate retained.' >&2; exit 1; }
  mv "$candidate" "$state/recovery.crt"
  (set -C; printf '%s\n' "$fingerprint" > "$state/recovery-fingerprint") || { echo 'Recovery identity incomplete; state retained.' >&2; exit 1; }
  echo 'Public certificate inspection copy retained for review.'
  echo 'Public synthetic recovery identity installed.';;
 backup)
  verify_bundle
  [ ! -f "$state/foundation.pid" ] && [ ! -f "$state/ledger.pid" ] || { echo 'Stop the recorded service processes before backup.' >&2; exit 1; }
  [ -f "$state/migrated" ] && [ -f "$state/recovery.crt" ] && [ -f "$state/recovery-fingerprint" ] && [ -x "$state/bin/garden-backup" ] || { echo 'Synthetic recovery configuration is incomplete.' >&2; exit 1; }
  [ ! -e "$state/backup-pending.tar" ] || { echo 'A prior backup needs review; state retained.' >&2; exit 1; }
  colima status "$profile" >/dev/null 2>&1 || { echo 'Start the synthetic database before backup.' >&2; exit 1; }
  "$state/bin/garden-runtime-audit" "$state/runtime" >/dev/null
  database=$(cat "$state/database"); case "$database" in ''|*[!0-9a-f]*) exit 1;; esac
  [ "$(docker_local inspect --format "{{ index .Config.Labels \"$label\" }}" "$database")" = "$profile" ] || { echo 'Database identity mismatch.' >&2; exit 1; }
  [ "$(docker_local inspect --format '{{.State.Running}}' "$database")" = true ] || { echo 'Synthetic database is stopped.' >&2; exit 1; }
  head_for() { docker_local exec "$database" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d ${db_name} -At -c "SELECT COALESCE(max(seq),0) FROM $1.operations"; }
  people=$(head_for garden_people); product=$(head_for garden_product); decision=$(head_for garden_decision)
  for value in "$people" "$product" "$decision"; do case "$value" in ''|*[!0-9]*) echo 'Ledger position unavailable.' >&2; exit 1;; esac; done
  [ -d "$state/evidence" ] || mkdir -m 700 "$state/evidence"
  material_port=$(docker_local port "$database" 5432/tcp | sed -n 's/^127\.0\.0\.1://p'); case "$material_port" in ''|*[!0-9]*) echo 'Synthetic loopback database port unavailable.' >&2; exit 1;; esac
  material_password=$(cat "$state/password-foundation")
  material_dsn="postgres://garden_foundation_writer:$material_password@127.0.0.1:$material_port/${db_name}?sslmode=disable&search_path=garden_product"
  if [ "$foundation_profile" = synthetic ]; then
   GARDEN_LOCAL_PROFILE=synthetic GARDEN_SYNTHETIC_PRODUCT_DSN="$material_dsn" "$bundle/bin/garden-backup" audit-materials
  else
   GARDEN_LOCAL_PROFILE=architecture-local GARDEN_ARCHITECTURE_PRODUCT_DSN="$material_dsn" "$bundle/bin/garden-backup" audit-materials
  fi
  [ -d "$state" ] && [ ! -L "$state" ] && [ "$(CDPATH= cd -- "$state" && pwd -P)" = "$state" ] && [ "$(stat_uid "$state")" = "$(id -u)" ] || { echo 'Service state identity is unsafe.' >&2; exit 1; }
  suffix=$(openssl rand -hex 12); case "$suffix" in ''|*[!0-9a-f]*) echo 'Invalid backup session identity.' >&2; exit 1;; esac
  [ "${#suffix}" -eq 24 ] || { echo 'Invalid backup session identity.' >&2; exit 1; }
  stage="$state/backup-stage-$suffix"; mkdir "$stage"
  printf '%s\n' "$suffix" > "$stage/.session-marker"
  payload="$stage/payload"; mkdir "$payload" "$payload/config" "$payload/evidence"
  for name in owner-public password-foundation password-product password-reader password-admin password-decision active-revision; do
   [ -f "$state/$name" ] && [ ! -L "$state/$name" ] || { echo 'Required service configuration unavailable; partial state retained.' >&2; exit 1; }
   cp "$state/$name" "$payload/config/$name"
  done
  cp "$tls_dir/service.crt" "$tls_dir/service.key" "$state/recovery.crt" "$payload/config/"
  cp -R "$state/migrations" "$payload/migrations"
  if [ -d "$state/evidence" ]; then
   [ -z "$(find "$state/evidence" -type l -print)" ] || { echo 'Evidence symlink found; partial state retained.' >&2; exit 1; }
   cp -R "$state/evidence/." "$payload/evidence/"
  fi
  docker_local exec "$database" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d ${db_name} -At -F '|' -c "SELECT material_id,node_id,content_ref,COALESCE(hash,'') FROM garden_product.materials WHERE retired_seq IS NULL ORDER BY material_id" > "$payload/external-references.txt"
  docker_local exec "$database" pg_dump -U garden_foundation_writer --format=custom --no-owner --no-privileges --schema=garden_people --schema=garden_product --schema=garden_decision ${db_name} > "$payload/ledger.dump"
  [ "$people" = "$(head_for garden_people)" ] && [ "$product" = "$(head_for garden_product)" ] && [ "$decision" = "$(head_for garden_decision)" ] || { echo 'Ledger positions changed during backup; partial state retained.' >&2; exit 1; }
  (set -C; tar -C "$payload" -cf - . > "$stage/archive.tar") || { echo 'Archive creation failed; partial state retained.' >&2; exit 1; }
  mkdir -p "$state/backups"
  fingerprint=$(cat "$state/recovery-fingerprint")
  GARDEN_LOCAL_PROFILE="$foundation_profile" "$bundle/bin/garden-backup" seal "$stage/archive.tar" "$fingerprint" "backup-$suffix" "$people" "$product" "$decision"
  cleanup_backup_stage "$state" "$stage" "$suffix" || { echo 'Backup sealed, but staging cleanup failed; private staging retained for review.' >&2; exit 1; }
  echo 'Synthetic encrypted backup complete. External references are inventoried, not automatically copied.';;
 share-backup)
  [ "$#" = 2 ] || { echo 'Provide the synthetic backup ID.' >&2; exit 1; }
  case "$2" in backup-*) backup_suffix=${2#backup-};; *) echo 'Invalid backup ID.' >&2; exit 1;; esac
  case "$backup_suffix" in ''|*[!0-9a-f]*) echo 'Invalid backup ID.' >&2; exit 1;; esac
  [ "${#backup_suffix}" -eq 24 ] || { echo 'Invalid backup ID.' >&2; exit 1; }
  for extension in cms json; do
   [ -f "$state/backups/$2.$extension" ] && [ ! -L "$state/backups/$2.$extension" ] || { echo 'Backup is incomplete.' >&2; exit 1; }
  done
  shared="/Users/Shared/garden-$foundation_profile-$2"
  mkdir -m 700 "$shared" || { echo 'Backup transfer destination exists or is unavailable; existing data retained.' >&2; exit 1; }
  for extension in cms json; do
   (set -C; cat "$state/backups/$2.$extension" > "$shared/$2.$extension") || { echo 'Backup transfer incomplete; retained for review.' >&2; exit 1; }
   chmod +a 'garden-owner allow read,readattr,readextattr,readsecurity' "$shared/$2.$extension"
  done
  chmod +a 'garden-owner allow list,search,readattr,readextattr,readsecurity' "$shared"
  printf 'Encrypted synthetic backup shared with garden-owner: %s\n' "$shared";;
 export-certificate)
  cert="$tls_dir/service.crt"
  [ -f "$cert" ] && [ ! -L "$cert" ] || { echo 'Service certificate unavailable.' >&2; exit 1; }
  public="/Users/Shared/$profile-service.crt"
  (umask 022; set -C; cat "$cert" > "$public") || { echo 'Certificate destination already exists or is unavailable; existing data retained.' >&2; exit 1; }
  fingerprint=$(openssl x509 -in "$cert" -outform DER | shasum -a 256 | awk '{print $1}')
  printf 'Public service certificate: %s\nService certificate SHA-256: %s\n' "$public" "$fingerprint";;
 start-db)
  start_runtime
  if [ ! -f "$state/database" ]; then
   volume="$profile-data"
   if [ -f "$state/volume" ]; then
    [ "$(cat "$state/volume")" = "$volume" ] || { echo 'Recorded volume identity mismatch.' >&2; exit 1; }
   else
    if docker_local volume inspect "$volume" >/dev/null 2>&1; then echo 'Unexpected existing volume; refusing to use it.' >&2; exit 1; fi
    printf '%s\n' "$volume" > "$state/volume"
   fi
   if docker_local volume inspect "$volume" >/dev/null 2>&1; then
    [ "$(docker_local volume inspect --format "{{ index .Labels \"$label\" }}" "$volume")" = "$profile" ] || { echo 'Volume identity mismatch; refusing to use it.' >&2; exit 1; }
   else
    docker_local volume create --label "${label}=$profile" "$volume" >/dev/null
   fi
   password=$(cat "$state/password-foundation")
   database=$(POSTGRES_PASSWORD="$password" docker_local create --name "$profile-db" --label "${label}=$profile" -e POSTGRES_USER=garden_foundation_writer -e POSTGRES_PASSWORD -e POSTGRES_DB=${db_name} -p 127.0.0.1::5432 -v "$volume:/var/lib/postgresql/data" 'postgres@sha256:0027bef26712baaee437a4ea48fdf3d2d2e2bc5f0d81615374408ca320f3c7e3')
   printf '%s\n' "$database" > "$state/database"
  fi
  database=$(cat "$state/database"); case "$database" in ''|*[!0-9a-f]*) echo 'Invalid database identity.' >&2; exit 1;; esac
  [ "$(docker_local inspect --format "{{ index .Config.Labels \"$label\" }}" "$database")" = "$profile" ] || { echo 'Database identity mismatch; state retained.' >&2; exit 1; }
  if [ "$(docker_local inspect --format '{{.State.Running}}' "$database")" != true ]; then docker_local start "$database" >/dev/null; fi
  count=0; until docker_local exec "$database" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d "$db_name" -At -c 'SELECT 1' >/dev/null 2>&1; do count=$((count+1)); [ "$count" -lt 60 ] || { echo 'Database did not become ready; state retained.' >&2; exit 1; }; sleep 1; done
  if [ ! -f "$state/migrated" ]; then
   existing=$(docker_local exec "$database" psql -U garden_foundation_writer -d ${db_name} -At -c "SELECT count(*) FROM pg_namespace WHERE nspname IN ('garden_people','garden_product','garden_decision')")
   [ "$existing" = 0 ] || { echo 'Incomplete or pre-existing schemas retained; refusing to overwrite.' >&2; exit 1; }
   for schema in garden_people garden_product garden_decision; do
    docker_local exec "$database" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d ${db_name} -c "CREATE SCHEMA $schema" >/dev/null
    for migration in "$state"/migrations/*.sql; do
     docker_local exec -i -e "PGOPTIONS=-c search_path=$schema" "$database" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d ${db_name} < "$migration" >/dev/null
    done
   done
   product=$(cat "$state/password-product"); reader=$(cat "$state/password-reader"); admin=$(cat "$state/password-admin"); decision=$(cat "$state/password-decision")
   printf "CREATE ROLE garden_product_writer LOGIN PASSWORD '%s'; CREATE ROLE garden_authority_reader LOGIN PASSWORD '%s'; CREATE ROLE garden_people_admin LOGIN PASSWORD '%s'; CREATE ROLE garden_decision_admin LOGIN PASSWORD '%s';\n" "$product" "$reader" "$admin" "$decision" | docker_local exec -i "$database" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d ${db_name} >/dev/null
   printf '%s\n' 'GRANT USAGE ON SCHEMA garden_product TO garden_product_writer; GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA garden_product TO garden_product_writer; GRANT USAGE,SELECT,UPDATE ON ALL SEQUENCES IN SCHEMA garden_product TO garden_product_writer; GRANT USAGE ON SCHEMA garden_people,garden_decision TO garden_authority_reader; GRANT SELECT ON ALL TABLES IN SCHEMA garden_people,garden_decision TO garden_authority_reader; GRANT USAGE ON SCHEMA garden_people TO garden_people_admin; GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA garden_people TO garden_people_admin; GRANT USAGE,SELECT,UPDATE ON ALL SEQUENCES IN SCHEMA garden_people TO garden_people_admin; GRANT USAGE ON SCHEMA garden_decision TO garden_decision_admin; GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA garden_decision TO garden_decision_admin; GRANT USAGE,SELECT,UPDATE ON ALL SEQUENCES IN SCHEMA garden_decision TO garden_decision_admin;' | docker_local exec -i "$database" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d ${db_name} >/dev/null
   printf '%s\n' "$profile" > "$state/migrated"
  fi
  echo 'Synthetic PostgreSQL is running. Its service and database administrators remain trusted.';;
 status)
  if [ ! -f "$state/database" ]; then echo 'Synthetic database has not been created.'; exit 0; fi
  colima status "$profile" >/dev/null 2>&1 || { echo 'Synthetic service runtime is stopped or unavailable.'; exit 0; }
  database=$(cat "$state/database"); case "$database" in ''|*[!0-9a-f]*) exit 1;; esac
  [ "$(docker_local inspect --format "{{ index .Config.Labels \"$label\" }}" "$database")" = "$profile" ] || { echo 'Database identity mismatch.' >&2; exit 1; }
  printf 'Synthetic database running: %s\n' "$(docker_local inspect --format '{{.State.Running}}' "$database")";;
 foundation-start|ledger-start)
  [ ! -e "$state/schema-upgrade-in-progress" ] && [ ! -e "$state/schema-promotion-required" ] || { echo 'Schema upgrade or promotion needs review.' >&2; exit 1; }
  [ ! -e "$state/promotion-in-progress" ] || { echo 'An earlier promotion needs review; refusing to start.' >&2; exit 1; }
  [ -f "$state/migrated" ] || { echo 'Start and initialize the synthetic database first.' >&2; exit 1; }
  start_runtime
  database=$(cat "$state/database"); case "$database" in ''|*[!0-9a-f]*) exit 1;; esac
  [ "$(docker_local inspect --format "{{ index .Config.Labels \"$label\" }}" "$database")" = "$profile" ] || { echo 'Database identity mismatch.' >&2; exit 1; }
  [ "$(docker_local inspect --format '{{.State.Running}}' "$database")" = true ] || { echo 'Synthetic database is stopped.' >&2; exit 1; }
  port=$(docker_local port "$database" 5432/tcp | sed -n 's/^127\.0\.0\.1://p'); case "$port" in ''|*[!0-9]*) echo 'Synthetic loopback database port unavailable.' >&2; exit 1;; esac
  public=$(cat "$state/owner-public"); cert="$tls_dir/service.crt"; key="$tls_dir/service.key"
  if [ "$command" = foundation-start ]; then
   executable="$state/bin/garden-foundation"; log="$state/foundation.log"; pidfile="$state/foundation.pid"
   [ ! -e "$pidfile" ] || { echo 'Foundation process state already exists; inspect it before restarting.' >&2; exit 1; }
   password=$(cat "$state/password-foundation")
   base="postgres://garden_foundation_writer:$password@127.0.0.1:$port/${db_name}?sslmode=disable"
   GARDEN_FOUNDATION_PROFILE="$foundation_profile" GARDEN_FOUNDATION_PEOPLE_DSN="$base&search_path=garden_people" GARDEN_FOUNDATION_PRODUCT_DSN="$base&search_path=garden_product" GARDEN_AUTH_ED25519_PUBLIC_BASE64="$public" GARDEN_ISSUER="$issuer" GARDEN_AUDIENCE="$audience" GARDEN_TLS_CERT_FILE="$cert" GARDEN_TLS_KEY_FILE="$key" "$executable" > "$log" 2>&1 &
  else
   executable="$state/bin/garden-ledger"; log="$state/ledger.log"; pidfile="$state/ledger.pid"
   [ ! -e "$pidfile" ] || { echo 'Ledger process state already exists; inspect it before restarting.' >&2; exit 1; }
   product=$(cat "$state/password-product"); reader=$(cat "$state/password-reader"); admin=$(cat "$state/password-admin"); decision=$(cat "$state/password-decision")
   productDSN="postgres://garden_product_writer:$product@127.0.0.1:$port/${db_name}?sslmode=disable&search_path=garden_product"
   peopleDSN="postgres://garden_authority_reader:$reader@127.0.0.1:$port/${db_name}?sslmode=disable&search_path=garden_people"
   decisionDSN="postgres://garden_authority_reader:$reader@127.0.0.1:$port/${db_name}?sslmode=disable&search_path=garden_decision"
   adminDSN="postgres://garden_people_admin:$admin@127.0.0.1:$port/${db_name}?sslmode=disable&search_path=garden_people"
   decisionAdminDSN="postgres://garden_decision_admin:$decision@127.0.0.1:$port/${db_name}?sslmode=disable&search_path=garden_decision"
   [ -d "$state/evidence" ] || mkdir -m 700 "$state/evidence"
   GARDEN_MATERIAL_DIR="$state/evidence" GARDEN_TARGET_DSN="$productDSN" GARDEN_PEOPLE_DSN="$peopleDSN" GARDEN_DECISION_DSN="$decisionDSN" GARDEN_ADMIN_PEOPLE_DSN="$adminDSN" GARDEN_ADMIN_DECISION_DSN="$decisionAdminDSN" GARDEN_OPERATIONAL_PROFILE=local-owner GARDEN_AUTH_ED25519_PUBLIC_BASE64="$public" GARDEN_ISSUER="$issuer" GARDEN_AUDIENCE="$audience" GARDEN_TENANT="$tenant" GARDEN_LEDGER_ID=product GARDEN_TLS_CERT_FILE="$cert" GARDEN_TLS_KEY_FILE="$key" GARDEN_BIND=127.0.0.1:0 "$executable" > "$log" 2>&1 &
  fi
  pid=$!; printf '%s\n' "$pid" > "$pidfile"
  count=0; until grep -q 'listening' "$log"; do
   if ! kill -0 "$pid" 2>/dev/null; then echo 'Service failed to start; log and state retained.' >&2; cat "$log" >&2; exit 1; fi
   count=$((count+1)); [ "$count" -lt 30 ] || { echo 'Service startup unresolved; state retained.' >&2; exit 1; }; sleep 1
  done
  address=$(sed -n 's/^Synthetic foundation listening: //p; s/^Architecture foundation listening: //p; s/^listening //p' "$log")
  fingerprint=$(openssl x509 -in "$cert" -outform DER | shasum -a 256 | awk '{print $1}')
  printf 'Synthetic service address: https://%s\nService certificate SHA-256: %s\n' "$address" "$fingerprint";;
 foundation-stop|ledger-stop)
  case "$command" in foundation-stop) name=garden-foundation; pidfile="$state/foundation.pid";; ledger-stop) name=garden-ledger; pidfile="$state/ledger.pid";; esac
  [ -f "$pidfile" ] || { echo 'No recorded process; no action taken.'; exit 0; }
  pid=$(cat "$pidfile"); case "$pid" in ''|*[!0-9]*) echo 'Invalid process identity.' >&2; exit 1;; esac
  actual=$(ps -p "$pid" -o command= 2>/dev/null || true)
  [ "$actual" = "$state/bin/$name" ] || { echo 'Process identity unavailable or changed; refusing to signal.' >&2; exit 1; }
  kill "$pid"
  rm "$pidfile"
  echo 'Synthetic service stopped; database and history retained.';;
 stop-db)
  [ ! -f "$state/foundation.pid" ] && [ ! -f "$state/ledger.pid" ] || { echo 'Stop the recorded service processes first.' >&2; exit 1; }
  require_recoveries_stopped
  [ -f "$state/database" ] || { echo 'No database recorded; no action taken.'; exit 0; }
  colima status "$profile" >/dev/null 2>&1 || { echo 'Service runtime already stopped.'; exit 0; }
  database=$(cat "$state/database"); case "$database" in ''|*[!0-9a-f]*) exit 1;; esac
  [ "$(docker_local inspect --format "{{ index .Config.Labels \"$label\" }}" "$database")" = "$profile" ] || { echo 'Database identity mismatch.' >&2; exit 1; }
  if [ "$(docker_local inspect --format '{{.State.Running}}' "$database")" = true ]; then docker_local stop "$database" >/dev/null; fi
  colima stop "$profile"
  echo 'Synthetic database and runtime stopped; persistent volume retained.';;
 *) echo 'Usage: garden-service-local.sh init <owner-public-key-file> | schema-upgrade <backup-id> | promote | import-recovery-certificate <file> <sha256> | backup | share-backup <id> | export-certificate | start-db | status | foundation-start | foundation-stop | ledger-start | ledger-stop | stop-db' >&2; exit 2;;
esac
