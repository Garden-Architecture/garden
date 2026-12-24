#!/bin/sh
set -eu
stat_uid() {
 if stat --version >/dev/null 2>&1; then
  stat -c '%u' "$1"
 else
  stat -f '%u' "$1"
 fi
}
# Start only the retained synthetic recovery target, never the source database.
[ "$(id -un)" = garden-service ] || { echo 'Run directly as garden-service.' >&2; exit 1; }
[ "$#" = 2 ] || { echo 'Expected init|foundation-start|ledger-start|foundation-stop|ledger-stop and recovery ID.' >&2; exit 1; }
command=$1; recovery=$2
case "$recovery" in recovery-*) suffix=${recovery#recovery-};; *) exit 1;; esac
case "$suffix" in ''|*[!0-9a-f]*) exit 1;; esac
[ "${#suffix}" -eq 24 ] || exit 1
home=${HOME:?}; state="$home/.garden-operational-synthetic"; root="$state/$recovery"; config="$root/config"
[ "$(stat_uid "$home")" = "$(id -u)" ] && [ -f "$root/comparison.txt" ] && [ -f "$root/target-container" ] || { echo 'Verified synthetic recovery state unavailable.' >&2; exit 1; }
unset DOCKER_HOST DOCKER_CONTEXT COLIMA_HOME LIMA_HOME LIMACTL LIMA_INSTANCE LIMA_SHELL LIMA_WORKDIR
unset DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH DYLD_INSERT_LIBRARIES
PATH="$state/runtime/bin:/usr/bin:/bin:/usr/sbin:/sbin"; export PATH
export DOCKER_CONFIG="$home/.garden-operational-docker"; umask 077
profile=$(cat "$state/profile"); case "$profile" in gardenop-*) psuffix=${profile#gardenop-};; *) exit 1;; esac
case "$psuffix" in ''|*[!0-9a-f]*) exit 1;; esac
socket="$home/.colima/$profile/docker.sock"; docker_local() { docker --host "unix://$socket" "$@"; }
target=$(cat "$root/target-container"); case "$target" in ''|*[!0-9a-f]*) exit 1;; esac
cert="$root/service-tls/service.crt"; key="$root/service-tls/service.key"
servicebin="$state/bin"
if [ -d "$root/pinned-bin" ] && [ ! -L "$root/pinned-bin" ]; then servicebin="$root/pinned-bin"; fi
case "$command" in
 init|export-certificate)
  if [ "$command" = init ]; then "$state/bin/garden-service-tls" recovery-init "$recovery"; fi
  public="/Users/Shared/garden-$recovery-service.crt"
  (umask 022; set -C; cat "$cert" > "$public") || { echo 'Public certificate destination unavailable; identity retained.' >&2; exit 1; }
  fingerprint=$(/usr/bin/openssl x509 -in "$cert" -outform DER | shasum -a 256 | awk '{print $1}')
  printf 'Public recovered-service certificate: %s\nRecovered-service certificate SHA-256: %s\n' "$public" "$fingerprint";;
 foundation-start|ledger-start)
  "$state/bin/garden-runtime-audit" "$state/runtime" >/dev/null
  colima status "$profile" >/dev/null 2>&1 || { echo 'Synthetic runtime unavailable.' >&2; exit 1; }
  [ "$(docker_local inspect --format '{{ index .Config.Labels "garden.synthetic.recovery" }}' "$target")" = "$recovery" ] && [ "$(docker_local inspect --format '{{ index .Config.Labels "garden.synthetic.source" }}' "$target")" = "$profile" ] || { echo 'Recovery server identity unavailable.' >&2; exit 1; }
  if [ "$(docker_local inspect --format '{{.State.Running}}' "$target")" != true ]; then docker_local start "$target" >/dev/null; fi
  attempt=0
  until docker_local exec "$target" psql -v ON_ERROR_STOP=1 -U garden_foundation_writer -d garden_local_synthetic -At -c 'SELECT 1' >/dev/null 2>&1; do
   attempt=$((attempt+1)); [ "$attempt" -lt 60 ] || { echo 'Recovery server unavailable; retained for review.' >&2; exit 1; }; sleep 1
  done
  port=$(docker_local port "$target" 5432/tcp | sed -n 's/^127\.0\.0\.1://p'); case "$port" in ''|*[!0-9]*) exit 1;; esac
  [ -f "$cert" ] && [ -f "$key" ] || { echo 'Recovered service identity unavailable; run init first.' >&2; exit 1; }
  public=$(cat "$config/owner-public")
  run=$(/usr/bin/openssl rand -hex 12); set -C
  if [ "$command" = foundation-start ]; then
   executable="$servicebin/garden-foundation"; log="$root/foundation-$run.log"; pidfile="$root/foundation.pid"; [ ! -e "$pidfile" ] || exit 1
   password=$(cat "$config/password-foundation"); base="postgres://garden_foundation_writer:$password@127.0.0.1:$port/garden_local_synthetic?sslmode=disable"
   GARDEN_FOUNDATION_PEOPLE_DSN="$base&search_path=garden_people" GARDEN_FOUNDATION_PRODUCT_DSN="$base&search_path=garden_product" GARDEN_AUTH_ED25519_PUBLIC_BASE64="$public" GARDEN_ISSUER=local-synthetic-issuer GARDEN_AUDIENCE=garden-local-synthetic GARDEN_TLS_CERT_FILE="$cert" GARDEN_TLS_KEY_FILE="$key" "$executable" > "$log" 2>&1 &
  else
   executable="$servicebin/garden-ledger"; log="$root/ledger-$run.log"; pidfile="$root/ledger.pid"; [ ! -e "$pidfile" ] || exit 1
   product=$(cat "$config/password-product"); reader=$(cat "$config/password-reader"); admin=$(cat "$config/password-admin"); decision=$(cat "$config/password-decision")
   [ -d "$root/evidence" ] || mkdir -m 700 "$root/evidence"
   GARDEN_MATERIAL_DIR="$root/evidence" GARDEN_TARGET_DSN="postgres://garden_product_writer:$product@127.0.0.1:$port/garden_local_synthetic?sslmode=disable&search_path=garden_product" GARDEN_PEOPLE_DSN="postgres://garden_authority_reader:$reader@127.0.0.1:$port/garden_local_synthetic?sslmode=disable&search_path=garden_people" GARDEN_DECISION_DSN="postgres://garden_authority_reader:$reader@127.0.0.1:$port/garden_local_synthetic?sslmode=disable&search_path=garden_decision" GARDEN_ADMIN_PEOPLE_DSN="postgres://garden_people_admin:$admin@127.0.0.1:$port/garden_local_synthetic?sslmode=disable&search_path=garden_people" GARDEN_ADMIN_DECISION_DSN="postgres://garden_decision_admin:$decision@127.0.0.1:$port/garden_local_synthetic?sslmode=disable&search_path=garden_decision" GARDEN_OPERATIONAL_PROFILE=local-owner GARDEN_AUTH_ED25519_PUBLIC_BASE64="$public" GARDEN_ISSUER=local-synthetic-issuer GARDEN_AUDIENCE=garden-local-synthetic GARDEN_TENANT=garden.synthetic GARDEN_LEDGER_ID=product GARDEN_TLS_CERT_FILE="$cert" GARDEN_TLS_KEY_FILE="$key" GARDEN_BIND=127.0.0.1:0 "$executable" > "$log" 2>&1 &
  fi
  pid=$!; printf '%s\n' "$pid" > "$pidfile"
  count=0; until grep -q 'listening' "$log"; do
   if ! kill -0 "$pid" 2>/dev/null; then echo 'Recovered service failed to start; log and state retained.' >&2; cat "$log" >&2; exit 1; fi
   count=$((count+1)); [ "$count" -lt 30 ] || { echo 'Recovered service startup unresolved.' >&2; exit 1; }; sleep 1
  done
  address=$(sed -n 's/^Synthetic foundation listening: //p; s/^listening //p' "$log")
  fingerprint=$(/usr/bin/openssl x509 -in "$cert" -outform DER | shasum -a 256 | awk '{print $1}')
  printf 'Recovered %s address: https://%s\nRecovered-service certificate SHA-256: %s\n' "$command" "$address" "$fingerprint";;
 foundation-stop|ledger-stop)
  case "$command" in foundation-stop) name=garden-foundation; pidfile="$root/foundation.pid";; ledger-stop) name=garden-ledger; pidfile="$root/ledger.pid";; esac
  [ -f "$pidfile" ] || { echo 'No recovered process recorded.'; exit 0; }
  pid=$(cat "$pidfile"); case "$pid" in ''|*[!0-9]*) exit 1;; esac
  [ "$(ps -p "$pid" -o command= 2>/dev/null || true)" = "$servicebin/$name" ] || { echo 'Recovered process identity mismatch.' >&2; exit 1; }
  kill "$pid"; rm "$pidfile"; echo 'Recovered synthetic service stopped; source and target retained.';;
 *) echo 'Unknown recovery command.' >&2; exit 2;;
esac
