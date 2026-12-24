#!/bin/sh
set -eu
stat_uid() {
 if stat --version >/dev/null 2>&1; then
  stat -c '%u' "$1"
 else
  stat -f '%u' "$1"
 fi
}
# Restores only an owner-verified synthetic backup to a new PostgreSQL server.
# Never removes a source or target, including after partial failure.
[ "$(id -un)" = garden-service ] || { echo 'Run directly as garden-service.' >&2; exit 1; }
home=${HOME:?HOME required}
case "${GARDEN_LOCAL_PROFILE:-synthetic}" in
 synthetic) state="$home/.garden-operational-synthetic"; db_name=garden_local_synthetic; prefix=gardenop; label=garden.synthetic.profile; label_recovery=garden.synthetic.recovery; label_source=garden.synthetic.source ;;
 architecture-local) state="$home/.garden-operational-architecture"; db_name=garden_architecture_local; prefix=gardenarch; label=garden.architecture.profile; label_recovery=garden.architecture.recovery; label_source=garden.architecture.source ;;
 *) echo 'Unknown local recovery profile.' >&2; exit 1 ;;
esac
[ "$(stat_uid "$home")" = "$(id -u)" ] || { echo 'Service home unavailable.' >&2; exit 1; }
[ "$#" = 3 ] || { echo 'Expected owner-verified archive, SHA-256 and unique recovery ID.' >&2; exit 1; }
archive=$1; digest=$2; recovery=$3
case "$recovery" in recovery-*) suffix=${recovery#recovery-};; *) echo 'Invalid recovery ID.' >&2; exit 1;; esac
case "$suffix" in ''|*[!0-9a-f]*) echo 'Invalid recovery ID.' >&2; exit 1;; esac
[ "${#suffix}" -eq 24 ] || { echo 'Invalid recovery ID.' >&2; exit 1; }
[ -f "$state/initialized" ] && [ -f "$state/profile" ] && [ -f "$state/database" ] || { echo 'Synthetic service state unavailable.' >&2; exit 1; }
[ ! -f "$state/ledger.pid" ] && [ ! -f "$state/foundation.pid" ] || { echo 'Stop the synthetic Ledger and foundation before comparison.' >&2; exit 1; }
unset DOCKER_HOST DOCKER_CONTEXT COLIMA_HOME LIMA_HOME LIMACTL LIMA_INSTANCE LIMA_SHELL LIMA_WORKDIR
unset DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH DYLD_INSERT_LIBRARIES
PATH="$state/runtime/bin:/usr/bin:/bin:/usr/sbin:/sbin"; export PATH
export DOCKER_CONFIG="$home/.garden-operational-docker"
umask 077
profile=$(cat "$state/profile"); case "$profile" in "$prefix"-*) profile_suffix=${profile#"$prefix"-};; *) exit 1;; esac
case "$profile_suffix" in ''|*[!0-9a-f]*) exit 1;; esac
[ -x "$state/bin/garden-recovery-extract" ] && [ -x "$state/bin/garden-recovery-check" ] && [ -x "$state/bin/garden-runtime-audit" ] || { echo 'Recovery tooling unavailable; reviewed promotion required.' >&2; exit 1; }
"$state/bin/garden-runtime-audit" "$state/runtime" >/dev/null
colima status "$profile" >/dev/null 2>&1 || { echo 'Synthetic database runtime is unavailable.' >&2; exit 1; }
socket="$home/.colima/$profile/docker.sock"
docker_local() { docker --host "unix://$socket" "$@"; }
source_id=$(cat "$state/database"); case "$source_id" in ''|*[!0-9a-f]*) exit 1;; esac
[ "$(docker_local inspect --format "{{ index .Config.Labels \"$label\" }}" "$source_id")" = "$profile" ] || { echo 'Synthetic source identity mismatch.' >&2; exit 1; }
[ "$(docker_local inspect --format '{{.State.Running}}' "$source_id")" = true ] || { echo 'Synthetic source is stopped.' >&2; exit 1; }
# The image digest is defined by the existing provisioner; never pull an image.
image='postgres@sha256:0027bef26712baaee437a4ea48fdf3d2d2e2bc5f0d81615374408ca320f3c7e3'
docker_local image inspect "$image" >/dev/null || { echo 'Existing pinned synthetic PostgreSQL image unavailable.' >&2; exit 1; }
"$state/bin/garden-recovery-extract" "$archive" "$digest" "$recovery"
restored="$state/$recovery"; config="$restored/config"
for name in foundation product reader admin decision; do
 password=$(cat "$config/password-$name"); case "$password" in ''|*[!0-9a-f]*) echo 'Invalid recovered synthetic credential; state retained.' >&2; exit 1;; esac
 [ "${#password}" -eq 48 ] || { echo 'Invalid recovered synthetic credential; state retained.' >&2; exit 1; }
done
export POSTGRES_PASSWORD=$(cat "$config/password-foundation")
target_name="$profile-$recovery"
if docker_local inspect "$target_name" >/dev/null 2>&1; then echo 'Recovery server name already exists; refusing to reuse it.' >&2; exit 1; fi
target_id=$(docker_local create --name "$target_name" --label "$label_recovery=$recovery" --label "$label_source=$profile" -e POSTGRES_USER=garden_foundation_writer -e POSTGRES_PASSWORD -e POSTGRES_DB=${db_name} -p 127.0.0.1::5432 "$image")
unset POSTGRES_PASSWORD
case "$target_id" in ''|*[!0-9a-f]*) echo 'Recovery server identity unavailable.' >&2; exit 1;; esac
(set -C; printf '%s\n' "$target_id" > "$restored/target-container") || { echo 'Recovery server record failed; container retained.' >&2; exit 1; }
docker_local start "$target_id" >/dev/null
attempt=0
until docker_local exec "$target_id" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d "$db_name" -At -c 'SELECT 1' >/dev/null 2>&1; do
 attempt=$((attempt+1)); [ "$attempt" -lt 60 ] || { echo 'Recovery server unavailable; target retained.' >&2; exit 1; }; sleep 1
done
docker_local exec -i "$target_id" pg_restore -U garden_foundation_writer --no-owner --no-privileges --exit-on-error -d ${db_name} < "$restored/ledger.dump"
product=$(cat "$config/password-product"); reader=$(cat "$config/password-reader"); admin=$(cat "$config/password-admin"); decision=$(cat "$config/password-decision")
printf "CREATE ROLE garden_product_writer LOGIN PASSWORD '%s'; CREATE ROLE garden_authority_reader LOGIN PASSWORD '%s'; CREATE ROLE garden_people_admin LOGIN PASSWORD '%s'; CREATE ROLE garden_decision_admin LOGIN PASSWORD '%s';\n" "$product" "$reader" "$admin" "$decision" | docker_local exec -i "$target_id" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d ${db_name} >/dev/null
printf '%s\n' 'GRANT USAGE ON SCHEMA garden_product TO garden_product_writer; GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA garden_product TO garden_product_writer; GRANT USAGE,SELECT,UPDATE ON ALL SEQUENCES IN SCHEMA garden_product TO garden_product_writer; GRANT USAGE ON SCHEMA garden_people,garden_decision TO garden_authority_reader; GRANT SELECT ON ALL TABLES IN SCHEMA garden_people,garden_decision TO garden_authority_reader; GRANT USAGE ON SCHEMA garden_people TO garden_people_admin; GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA garden_people TO garden_people_admin; GRANT USAGE,SELECT,UPDATE ON ALL SEQUENCES IN SCHEMA garden_people TO garden_people_admin; GRANT USAGE ON SCHEMA garden_decision TO garden_decision_admin; GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA garden_decision TO garden_decision_admin; GRANT USAGE,SELECT,UPDATE ON ALL SEQUENCES IN SCHEMA garden_decision TO garden_decision_admin;' | docker_local exec -i "$target_id" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d ${db_name} >/dev/null
# Compare the entire known durable table set, including projections and genesis.
# This comparison requires all trusted source writers to remain quiescent.
for schema in garden_people garden_product garden_decision; do
 for table in namespaces plans operations nodes role_assignments links materials policy_sets proposal_sets resolutions garden_genesis garden_ledger_identity; do
  query="SELECT count(*),md5(COALESCE(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text),'')) FROM $schema.$table t"
  original=$(docker_local exec "$source_id" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d ${db_name} -At -c "$query")
  recovered=$(docker_local exec "$target_id" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d ${db_name} -At -c "$query")
  [ "$original" = "$recovered" ] || { echo "Recovery comparison differs for $schema.$table; target retained." >&2; exit 1; }
 done
done
port=$(docker_local port "$target_id" 5432/tcp | sed -n 's/^127\.0\.0\.1://p'); case "$port" in ''|*[!0-9]*) echo 'Recovery loopback port unavailable; target retained.' >&2; exit 1;; esac
password=$(cat "$config/password-foundation")
base="postgres://garden_foundation_writer:$password@127.0.0.1:$port/${db_name}?sslmode=disable"
GARDEN_RECOVERY_MATERIAL_ROOT="$restored/evidence" GARDEN_RECOVERY_PEOPLE_DSN="$base&search_path=garden_people" GARDEN_RECOVERY_PRODUCT_DSN="$base&search_path=garden_product" GARDEN_RECOVERY_DECISION_DSN="$base&search_path=garden_decision" "$state/bin/garden-recovery-check"
printf '%s\n' 'matched source table contents while trusted writers were quiescent' > "$restored/comparison.txt"
printf 'Synthetic backup restored to independent PostgreSQL server: %s\n' "$recovery"
echo 'Source and restored table contents match; recovery server retained for further verification.'
