#!/bin/sh
set -eu
# Synthetic local development only. Never removes a database, container, volume or user file.
state="$PWD/.garden-dev"; settings="$state/settings"; command=${1:-}
if ! docker version --format '{{.Server.Version}}' >/dev/null 2>&1; then
 echo 'Docker is unavailable or access is denied; Garden state was not changed.' >&2
 exit 1
fi
if [ "$command" = provision ]; then
 if [ -e "$state" ]; then
  [ -f "$state/provisioned" ] && [ -f "$settings" ] && [ -f "$state/container" ] || { echo 'Existing development state is incomplete; refusing to overwrite it.' >&2; exit 1; }
  prior_id=$(sed -n 's/^DEV_ID=//p' "$settings"); prior_container=$(cat "$state/container")
  case "$prior_id:$prior_container" in *[!0-9a-f:]*|:|*:) echo 'Invalid existing identity.' >&2; exit 1;; esac
  [ "$(cat "$state/provisioned")" = "$prior_id" ] && [ "$(docker inspect --format '{{ index .Config.Labels "garden.development.id" }}' "$prior_container" 2>/dev/null || true)" = "$prior_id" ] || { echo 'Existing development identity does not match; refusing action.' >&2; exit 1; }
  echo 'Development Garden already provisioned; existing data retained.'; exit 0
 fi
 if [ ! -d components/registry/node_modules ]; then npm ci --prefix components/registry --ignore-scripts --no-audit --no-fund; fi
 umask 077; mkdir "$state" "$state/bin" "$state/log"
 id=$(openssl rand -hex 12); password=$(openssl rand -hex 24); key=$(openssl rand -base64 32); volume="garden-dev-$id"; name="garden-dev-$id"
 printf 'DEV_ID=%s\nDEV_PASSWORD=%s\nDEV_KEY=%s\nDEV_VOLUME=%s\nDEV_NAME=%s\n' "$id" "$password" "$key" "$volume" "$name" > "$settings"
 docker volume create --label "garden.development.id=$id" "$volume" >/dev/null
 container=$(docker create --name "$name" --label "garden.development.id=$id" -e POSTGRES_USER=garden_dev -e "POSTGRES_PASSWORD=$password" -e POSTGRES_DB=garden_dev -p 127.0.0.1::5432 -v "$volume:/var/lib/postgresql/data" postgres:17)
 printf '%s\n' "$container" > "$state/container"; docker start "$container" >/dev/null
 attempt=0; until docker exec "$container" psql -v ON_ERROR_STOP=1 -U garden_dev -d garden_dev -At -c 'SELECT 1' >/dev/null 2>&1; do attempt=$((attempt+1)); [ "$attempt" -lt 30 ] || { echo 'Database did not become ready; state preserved.' >&2; exit 1; }; sleep 1; done
 port=$(docker port "$container" 5432/tcp | sed -n 's/^127\.0\.0\.1://p'); [ -n "$port" ] || exit 1
 go build -o "$state/bin/garden-dev" ./cmd/garden-dev
 npm run build --prefix components/registry >/dev/null
 GARDEN_DEV_DSN="postgres://garden_dev:$password@127.0.0.1:$port/garden_dev?sslmode=disable" GARDEN_DEV_KEY="$key" "$state/bin/garden-dev" provision
 docker stop "$container" >/dev/null
 printf '%s\n' "$id" > "$state/provisioned"
 echo 'Provisioned; database stopped. Start with scripts/dev-garden.sh start.'; exit 0
fi
[ -f "$settings" ] && [ -f "$state/container" ] || { echo 'Development Garden not provisioned.' >&2; exit 1; }
id=$(sed -n 's/^DEV_ID=//p' "$settings"); password=$(sed -n 's/^DEV_PASSWORD=//p' "$settings"); key=$(sed -n 's/^DEV_KEY=//p' "$settings"); container=$(cat "$state/container")
case "$id" in ''|*[!0-9a-f]*) echo 'Invalid development identity.' >&2; exit 1;; esac
case "$container" in ''|*[!0-9a-f]*) echo 'Invalid container identity.' >&2; exit 1;; esac
label=$(docker inspect --format '{{ index .Config.Labels "garden.development.id" }}' "$container" 2>/dev/null || true)
[ "$label" = "$id" ] || { echo 'Database identity does not match; refusing action.' >&2; exit 1; }
ledger_container=''
if [ -f "$state/ledger-container" ]; then
 ledger_container=$(cat "$state/ledger-container"); case "$ledger_container" in ''|*[!0-9a-f]*) echo 'Invalid Ledger container identity.' >&2; exit 1;; esac
 ledger_label=$(docker inspect --format '{{ index .Config.Labels "garden.development.id" }}' "$ledger_container" 2>/dev/null || true)
 [ "$ledger_label" = "$id" ] || { echo 'Ledger identity does not match; refusing action.' >&2; exit 1; }
fi
# Additional Ledger containers are separately labelled and independently stoppable.
for role in people decision; do
 role_file="$state/$role-container"
 if [ -f "$role_file" ]; then
  role_container=$(cat "$role_file"); case "$role_container" in ''|*[!0-9a-f]*) echo 'Invalid authority container identity.' >&2; exit 1;; esac
  role_label=$(docker inspect --format '{{ index .Config.Labels "garden.development.id" }}' "$role_container" 2>/dev/null || true)
  [ "$role_label" = "$id" ] || { echo 'Authority container identity does not match.' >&2; exit 1; }
 fi
done
if [ "$command" = update ]; then
 [ -n "$ledger_container" ] || { echo 'Start the Garden once before updating.' >&2; exit 1; }
 [ "$(docker inspect --format '{{.State.Running}}' "$ledger_container")" != true ] || { echo 'Stop development services before updating.' >&2; exit 1; }
 for role in people decision; do if [ -f "$state/$role-container" ] && [ "$(docker inspect --format '{{.State.Running}}' "$(cat "$state/$role-container")")" = true ]; then echo 'Stop authority services before updating.' >&2; exit 1; fi; done
 arch=$(docker info --format '{{.Architecture}}'); case "$arch" in aarch64|arm64) goarch=arm64;; x86_64|amd64) goarch=amd64;; *) echo 'Unsupported Docker architecture.' >&2; exit 1;; esac
 CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -o "$state/bin/garden-ledger-linux" ./cmd/garden-ledger
 go build -o "$state/bin/garden-dev" ./cmd/garden-dev
 npm run build --prefix components/registry >/dev/null
 docker cp "$state/bin/garden-ledger-linux" "$ledger_container:/garden-ledger"
 for role in people decision; do if [ -f "$state/$role-container" ]; then docker cp "$state/bin/garden-ledger-linux" "$(cat "$state/$role-container"):/garden-ledger"; fi; done
 echo 'Development executables updated; database and volume unchanged.'; exit 0
fi
if [ "$command" = stop-people ]; then
 [ -f "$state/people-container" ] || { echo 'People service not provisioned.' >&2; exit 1; }
 role_container=$(cat "$state/people-container")
 if [ "$(docker inspect --format '{{.State.Running}}' "$role_container")" = true ]; then docker stop "$role_container" >/dev/null; fi
 echo 'Development People service stopped; its authoritative data is retained.'; exit 0
fi
if [ "$command" = stop ]; then
 for role in people decision; do if [ -f "$state/$role-container" ]; then role_container=$(cat "$state/$role-container"); if [ "$(docker inspect --format '{{.State.Running}}' "$role_container")" = true ]; then docker stop "$role_container" >/dev/null; fi; fi; done
 if [ -n "$ledger_container" ] && [ "$(docker inspect --format '{{.State.Running}}' "$ledger_container")" = true ]; then docker stop "$ledger_container" >/dev/null; fi
 if [ "$(docker inspect --format '{{.State.Running}}' "$container")" = true ]; then docker stop "$container" >/dev/null; fi
 echo 'Development services stopped; authoritative data and volume retained.'; exit 0
fi
if [ "$command" = status ]; then
 db_status=$(docker inspect --format '{{.State.Running}}' "$container"); ledger_status=false
 if [ -n "$ledger_container" ]; then ledger_status=$(docker inspect --format '{{.State.Running}}' "$ledger_container"); fi
 people_status=false; decision_status=false
 if [ -f "$state/people-container" ]; then people_status=$(docker inspect --format '{{.State.Running}}' "$(cat "$state/people-container")"); fi
 if [ -f "$state/decision-container" ]; then decision_status=$(docker inspect --format '{{.State.Running}}' "$(cat "$state/decision-container")"); fi
 echo "Development database: $db_status; target: $ledger_status; People: $people_status; Decision: $decision_status. Data retained in its labelled Docker volume."; exit 0
fi
if [ "$command" = start ]; then
 if [ "$(docker inspect --format '{{.State.Running}}' "$container")" != true ]; then docker start "$container" >/dev/null; fi
 attempt=0; until docker exec "$container" psql -v ON_ERROR_STOP=1 -U garden_dev -d garden_dev -At -c 'SELECT 1' >/dev/null 2>&1; do attempt=$((attempt+1)); [ "$attempt" -lt 30 ] || { echo 'Database did not become ready.' >&2; exit 1; }; sleep 1; done
 network="garden-dev-$id"; network_label=$(docker network inspect --format '{{ index .Labels "garden.development.id" }}' "$network" 2>/dev/null || true)
 if [ -z "$network_label" ]; then docker network create --label "garden.development.id=$id" "$network" >/dev/null; network_label=$id; fi
 [ "$network_label" = "$id" ] || { echo 'Network identity does not match.' >&2; exit 1; }
 connected=$(docker inspect --format "{{with index .NetworkSettings.Networks \"$network\"}}{{.NetworkID}}{{end}}" "$container")
 if [ -z "$connected" ]; then docker network connect --alias garden-db "$network" "$container"; fi
 if [ -z "$ledger_container" ]; then
  arch=$(docker info --format '{{.Architecture}}'); case "$arch" in aarch64|arm64) goarch=arm64;; x86_64|amd64) goarch=amd64;; *) echo 'Unsupported Docker architecture.' >&2; exit 1;; esac
  CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -o "$state/bin/garden-ledger-linux" ./cmd/garden-ledger
  image="garden-dev-$id"
  printf 'FROM alpine:latest\nCOPY garden-ledger-linux /garden-ledger\nUSER 65534:65534\nENTRYPOINT ["/garden-ledger"]\n' | docker build -q -t "$image" -f - "$state/bin" >/dev/null
  internal="postgres://garden_dev:$password@garden-db:5432/garden_dev?sslmode=disable"
  ledger_container=$(docker create --name "$image-ledger" --label "garden.development.id=$id" --network "$network" -p 127.0.0.1::8080 -e "GARDEN_TARGET_DSN=$internal&search_path=garden_target" -e "GARDEN_PEOPLE_DSN=$internal&search_path=garden_people" -e "GARDEN_DECISION_DSN=$internal&search_path=garden_decision" -e GARDEN_TENANT=development.test -e GARDEN_LEDGER_ID=target -e GARDEN_ISSUER=garden-development -e GARDEN_AUDIENCE=garden-development -e "GARDEN_AUTH_KEY_BASE64=$key" -e GARDEN_BIND=0.0.0.0:8080 -e GARDEN_CONTAINER_BIND=synthetic-loopback-published "$image")
  printf '%s\n' "$ledger_container" > "$state/ledger-container"
 fi
 if [ "$(docker inspect --format '{{.State.Running}}' "$ledger_container")" != true ]; then docker start "$ledger_container" >/dev/null; fi
 ledger_port=$(docker port "$ledger_container" 8080/tcp | sed -n 's/^127\.0\.0\.1://p'); [ -n "$ledger_port" ] || exit 1
 attempt=0; while :; do
  status=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$ledger_port/v1/ledgers/target/node?id=readiness" || true)
  [ "$status" = 401 ] && break
  if [ "$(docker inspect --format '{{.State.Running}}' "$ledger_container")" != true ]; then echo 'Ledger failed to start; state preserved.' >&2; exit 1; fi
  attempt=$((attempt+1)); [ "$attempt" -lt 30 ] || { echo 'Ledger startup timed out.' >&2; exit 1; }; sleep 1
 done
 # Run People and Decision as separate read-service processes with Ledger-specific scopes.
 image="garden-dev-$id"; internal="postgres://garden_dev:$password@garden-db:5432/garden_dev?sslmode=disable"
 for role in people decision; do
  role_file="$state/$role-container"
  if [ -f "$role_file" ]; then role_container=$(cat "$role_file"); else
   role_container=$(docker create --name "$image-$role" --label "garden.development.id=$id" --network "$network" -p 127.0.0.1::8080 -e "GARDEN_TARGET_DSN=$internal&search_path=garden_$role" -e "GARDEN_PEOPLE_DSN=$internal&search_path=garden_people" -e "GARDEN_DECISION_DSN=$internal&search_path=garden_decision" -e GARDEN_TENANT=development.test -e "GARDEN_LEDGER_ID=$role" -e GARDEN_ISSUER=garden-development -e GARDEN_AUDIENCE=garden-development -e "GARDEN_AUTH_KEY_BASE64=$key" -e GARDEN_BIND=0.0.0.0:8080 -e GARDEN_CONTAINER_BIND=synthetic-loopback-published "$image")
   printf '%s\n' "$role_container" > "$role_file"; docker cp "$state/bin/garden-ledger-linux" "$role_container:/garden-ledger"
  fi
  if [ "$(docker inspect --format '{{.State.Running}}' "$role_container")" != true ]; then docker start "$role_container" >/dev/null; fi
  role_port=$(docker port "$role_container" 8080/tcp | sed -n 's/^127\.0\.0\.1://p'); [ -n "$role_port" ] || exit 1
  attempt=0; while :; do
   status=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$role_port/v1/ledgers/$role/node?id=readiness" || true)
   [ "$status" = 401 ] && break
   if [ "$(docker inspect --format '{{.State.Running}}' "$role_container")" != true ]; then echo "$role service failed to start; state preserved." >&2; exit 1; fi
   attempt=$((attempt+1)); [ "$attempt" -lt 30 ] || { echo "$role startup timed out." >&2; exit 1; }; sleep 1
  done
 done
 echo 'Development database and Ledger services started on loopback.'; exit 0
fi
case "$command" in interact|recheck|renew|verify) ;; *) echo 'Usage: scripts/dev-garden.sh provision|start|status|interact|recheck|renew|verify|stop|stop-people|update' >&2; exit 2;; esac
[ -n "$ledger_container" ] && [ "$(docker inspect --format '{{.State.Running}}' "$ledger_container")" = true ] || { echo 'Start the development Garden first.' >&2; exit 1; }
port=$(docker port "$container" 5432/tcp | sed -n 's/^127\.0\.0\.1://p'); ledger_port=$(docker port "$ledger_container" 8080/tcp | sed -n 's/^127\.0\.0\.1://p'); [ -n "$port" ] && [ -n "$ledger_port" ] || exit 1
if [ "$command" = interact ]; then action=interact; elif [ "$command" = recheck ]; then action=recheck; elif [ "$command" = renew ]; then action=renew; else action=inspect; fi
people_port=''; decision_port=''
if [ -f "$state/people-container" ]; then people_port=$(docker port "$(cat "$state/people-container")" 8080/tcp 2>/dev/null | sed -n 's/^127\.0\.0\.1://p'); fi
if [ -f "$state/decision-container" ]; then decision_port=$(docker port "$(cat "$state/decision-container")" 8080/tcp 2>/dev/null | sed -n 's/^127\.0\.0\.1://p'); fi
[ -n "$people_port" ] || people_port=1; [ -n "$decision_port" ] || decision_port=1
GARDEN_DEV_DSN="postgres://garden_dev:$password@127.0.0.1:$port/garden_dev?sslmode=disable" GARDEN_DEV_KEY="$key" GARDEN_DEV_API="http://127.0.0.1:$ledger_port" GARDEN_DEV_PEOPLE_API="http://127.0.0.1:$people_port" GARDEN_DEV_DECISION_API="http://127.0.0.1:$decision_port" "$state/bin/garden-dev" "$action"
