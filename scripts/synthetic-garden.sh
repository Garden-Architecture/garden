#!/bin/sh
set -eu
# GARDEN_SYNTHETIC_DOCKER lets offline tests substitute a verified local stub.
docker_exec() { "${GARDEN_SYNTHETIC_DOCKER:-docker}" "$@"; }
# Both PostgreSQL containers are created for this invocation and contain only
# synthetic fixture data. Their exact IDs are the only resources cleaned up.
[ -d components/registry/node_modules ] || { echo 'Install locked TypeScript dependencies first: npm ci --prefix components/registry' >&2; exit 1; }
fixture_id=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
source_id=$(docker_exec run -d --rm --label "garden.synthetic.fixture=$fixture_id" --label garden.synthetic.role=source -e POSTGRES_USER=garden_test -e POSTGRES_PASSWORD=synthetic-test-only -e POSTGRES_DB=garden_test -p 127.0.0.1::5432 postgres:17)
recovery_id=''
source_started=''
recovery_started=''
fixture_marker() {
 docker_exec inspect --format "{{index .Config.Labels \"garden.synthetic.fixture\"}}|{{index .Config.Labels \"garden.synthetic.role\"}}|{{.State.StartedAt}}" "$1" 2>/dev/null || true
}
cleanup() {
 # Match the exact recorded identity with a case pattern: unlike a trailing
 # failing test, this cannot abort cleanup under set -e in a signal trap.
 case "$(fixture_marker "$source_id")" in
  "$fixture_id|source|$source_started") docker_exec stop "$source_id" >/dev/null;;
 esac
 case "$(fixture_marker "$recovery_id")" in
  "$fixture_id|recovery|$recovery_started") docker_exec stop "$recovery_id" >/dev/null;;
 esac
}
source_started=$(docker_exec inspect --format '{{.State.StartedAt}}' "$source_id")
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap cleanup EXIT
recovery_id=$(docker_exec run -d --rm --label "garden.synthetic.fixture=$fixture_id" --label garden.synthetic.role=recovery -e POSTGRES_USER=garden_test -e POSTGRES_PASSWORD=synthetic-test-only -e POSTGRES_DB=garden_test -p 127.0.0.1::5432 postgres:17) || { echo 'Synthetic recovery database failed to start' >&2; exit 1; }
[ "$source_id" != "$recovery_id" ] || { echo 'Synthetic recovery identity collision' >&2; exit 1; }
recovery_started=$(docker_exec inspect --format '{{.State.StartedAt}}' "$recovery_id")
for container_id in "$source_id" "$recovery_id"; do
 attempt=0
 until docker_exec exec "$container_id" psql -v ON_ERROR_STOP=1 -U garden_test -d garden_test -At -c 'SELECT 1' >/dev/null 2>&1; do
  attempt=$((attempt+1)); if [ "$attempt" -ge 30 ]; then echo 'Synthetic database failed to start' >&2; exit 1; fi; sleep 1
 done
done
source_port=$(docker_exec port "$source_id" 5432/tcp | sed -n 's/^127\.0\.0\.1://p')
recovery_port=$(docker_exec port "$recovery_id" 5432/tcp | sed -n 's/^127\.0\.0\.1://p')
[ -n "$source_port" ] && [ -n "$recovery_port" ] && [ "$source_port" != "$recovery_port" ] || { echo 'Independent loopback database ports unavailable' >&2; exit 1; }
GARDEN_SYNTHETIC_DSN="postgres://garden_test:synthetic-test-only@127.0.0.1:$source_port/garden_test?sslmode=disable" \
GARDEN_SYNTHETIC_RECOVERY_DSN="postgres://garden_test:synthetic-test-only@127.0.0.1:$recovery_port/garden_test?sslmode=disable" \
GARDEN_SYNTHETIC_SOURCE_CONTAINER="$source_id" GARDEN_SYNTHETIC_RECOVERY_CONTAINER="$recovery_id" \
GARDEN_SYNTHETIC_FIXTURE="$fixture_id" GARDEN_SYNTHETIC_VERIFICATION_SCOPE=full \
python3 scripts/with-dev-storage.py -- go run ./cmd/garden-synthetic
