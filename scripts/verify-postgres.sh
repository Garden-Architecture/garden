#!/bin/sh
set -eu
# An ephemeral container on a random loopback port; never connects to an existing database.
container_id=$(docker run -d --rm -e POSTGRES_USER=garden_test -e POSTGRES_PASSWORD=synthetic-test-only -e POSTGRES_DB=garden_test -p 127.0.0.1::5432 postgres:17)
restore_container_id=''
cleanup() { [ -z "$restore_container_id" ] || docker stop "$restore_container_id" >/dev/null; docker stop "$container_id" >/dev/null; }
trap cleanup EXIT HUP INT TERM
restore_container_id=$(docker run -d --rm -e POSTGRES_USER=garden_test -e POSTGRES_PASSWORD=synthetic-test-only -e POSTGRES_DB=garden_test -p 127.0.0.1::5432 postgres:17)
attempt=0
until docker exec "$container_id" psql -v ON_ERROR_STOP=1 -U garden_test -d garden_test -At -c 'SELECT 1' >/dev/null 2>&1; do
 attempt=$((attempt + 1))
 if [ "$attempt" -ge 30 ]; then echo 'PostgreSQL failed to become ready' >&2; exit 1; fi
 sleep 1
done
attempt=0
until docker exec "$restore_container_id" psql -v ON_ERROR_STOP=1 -U garden_test -d garden_test -At -c 'SELECT 1' >/dev/null 2>&1; do
 attempt=$((attempt + 1))
 if [ "$attempt" -ge 30 ]; then echo 'Independent recovery PostgreSQL failed to become ready' >&2; exit 1; fi
 sleep 1
done
port=$(docker port "$container_id" 5432/tcp | sed -n 's/^127\.0\.0\.1://p')
[ -n "$port" ] || { echo 'No loopback PostgreSQL port' >&2; exit 1; }
restore_port=$(docker port "$restore_container_id" 5432/tcp | sed -n 's/^127\.0\.0\.1://p')
[ -n "$restore_port" ] && [ "$restore_port" != "$port" ] && [ "$restore_container_id" != "$container_id" ] || { echo 'Independent recovery PostgreSQL identity unavailable' >&2; exit 1; }
GARDEN_REQUIRE_POSTGRES=1 GARDEN_TEST_POSTGRES_CONTAINER="$container_id" GARDEN_TEST_DATABASE_URL="postgres://garden_test:synthetic-test-only@127.0.0.1:$port/garden_test?sslmode=disable" GARDEN_TEST_RESTORE_CONTAINER="$restore_container_id" GARDEN_TEST_RESTORE_DATABASE_URL="postgres://garden_test:synthetic-test-only@127.0.0.1:$restore_port/garden_test?sslmode=disable" go test -count=1 ./...
