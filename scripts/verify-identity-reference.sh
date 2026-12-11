#!/bin/sh
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd -P)
cd "$repo"

fail() {
  printf '%s\n' "identity-reference verification: $*" >&2
  exit 1
}

if command -v docker-compose >/dev/null 2>&1; then
  compose_kind=standalone
elif docker compose version >/dev/null 2>&1; then
  compose_kind=plugin
else
  fail "neither docker-compose nor the docker compose plugin is available"
fi

compose() {
  if [ "$compose_kind" = plugin ]; then
    docker compose "$@"
  else
    docker-compose "$@"
  fi
}

if [ -n "${TMPDIR:-}" ]; then
  temp_base=$TMPDIR
elif [ -d /private/tmp ] && [ -w /private/tmp ]; then
  temp_base=/private/tmp
else
  temp_base=${TMPDIR:-/tmp}
fi
temp_base=${temp_base%/}
canonical_base=$(cd -P "$temp_base" && pwd -P) || fail "temporary base is unavailable"
temp_dir=$(mktemp -d "$temp_base/garden-identity-reference.XXXXXX") || fail "temporary directory allocation failed"
canonical_dir=$(cd -P "$temp_dir" && pwd -P) || fail "temporary directory identity is unavailable"
case "$canonical_dir" in
  "$canonical_base"/garden-identity-reference.*) ;;
  *) fail "temporary directory escaped its expected prefix" ;;
esac
[ ! -L "$temp_dir" ] || fail "temporary directory must not be a symbolic link"

stat_uid() {
  # BSD and GNU stat interpret -f differently; GNU stat may print filesystem
  # information and still return success. Inspect the directory itself.
  python3 -c 'import os, sys; print(os.lstat(sys.argv[1]).st_uid)' "$1"
}

[ "$(stat_uid "$canonical_dir")" = "$(id -u)" ] || fail "temporary directory ownership mismatch"
: >"$canonical_dir/.garden-session-marker" || fail "temporary directory marker failed"
[ -f "$canonical_dir/.garden-session-marker" ] || fail "temporary directory marker is missing"

verify_temp_dir() {
  [ -d "$canonical_dir" ] || return 1
  [ ! -L "$temp_dir" ] || return 1
  current=$(cd -P "$canonical_dir" && pwd -P) || return 1
  [ "$current" = "$canonical_dir" ] || return 1
  case "$canonical_dir" in
    "$canonical_base"/garden-identity-reference.*) ;;
    *) return 1 ;;
  esac
  [ "$(stat_uid "$canonical_dir")" = "$(id -u)" ] || return 1
  [ -f "$canonical_dir/.garden-session-marker" ] || return 1
}

project="garden-identity-reference-$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
project=$(printf '%s' "$project" | tr '[:upper:]' '[:lower:]')
started=0

cleanup() {
  rc=$?
  trap - EXIT HUP INT TERM
  if [ "$started" = 1 ]; then
    if [ "$rc" -ne 0 ]; then
      printf '%s\n' "identity-reference verification: project $project failed; bounded service logs follow" >&2
      compose --project-name "$project" -f deploy/compose.identity-reference.yml ps >&2 || true
      compose --project-name "$project" -f deploy/compose.identity-reference.yml logs --no-color --tail 80 >&2 || true
    fi
    compose --project-name "$project" -f deploy/compose.identity-reference.yml down --volumes --remove-orphans >/dev/null 2>&1 || true
  fi
  if verify_temp_dir; then
    rm -rf -- "$canonical_dir"
  fi
  exit "$rc"
}
trap cleanup EXIT HUP INT TERM

random_secret() {
  python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
}

pick_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

GARDEN_IDENTITY_DB_PORT=$(pick_port) || fail "database port allocation failed"
GARDEN_IDENTITY_PROVIDER_PORT=$(pick_port) || fail "provider port allocation failed"
[ "$GARDEN_IDENTITY_DB_PORT" != "$GARDEN_IDENTITY_PROVIDER_PORT" ] || fail "allocated ports collided"

GARDEN_IDENTITY_HUMAN_USERNAME="human-$(random_secret)"
GARDEN_IDENTITY_HUMAN_PASSWORD=$(random_secret)
GARDEN_IDENTITY_HUMAN_SUBJECT=human:garden-owner
GARDEN_IDENTITY_HUMAN_CLIENT_ID=garden-human-cli
GARDEN_IDENTITY_HUMAN_REDIRECT_URI=http://127.0.0.1:18080/callback
GARDEN_IDENTITY_HUMAN_SCOPES=ledger.read:product,ledger.plan,ledger.apply
GARDEN_IDENTITY_SOFTWARE_CLIENT_ID="software-$(random_secret)"
GARDEN_IDENTITY_SOFTWARE_CLIENT_SECRET=$(random_secret)
GARDEN_IDENTITY_SOFTWARE_SUBJECT=software:garden-agent
GARDEN_IDENTITY_SOFTWARE_SCOPES=ledger.read:product,ledger.plan,ledger.apply
GARDEN_IDENTITY_SERVICE_CLIENT_ID="service-$(random_secret)"
GARDEN_IDENTITY_SERVICE_CLIENT_SECRET=$(random_secret)
GARDEN_IDENTITY_SERVICE_SUBJECT=service:garden-worker
GARDEN_IDENTITY_SERVICE_SCOPES=ledger.read:product,ledger.plan
export GARDEN_IDENTITY_DB_PORT GARDEN_IDENTITY_PROVIDER_PORT
export GARDEN_IDENTITY_HUMAN_USERNAME GARDEN_IDENTITY_HUMAN_PASSWORD GARDEN_IDENTITY_HUMAN_SUBJECT
export GARDEN_IDENTITY_HUMAN_CLIENT_ID GARDEN_IDENTITY_HUMAN_REDIRECT_URI GARDEN_IDENTITY_HUMAN_SCOPES
export GARDEN_IDENTITY_SOFTWARE_CLIENT_ID GARDEN_IDENTITY_SOFTWARE_CLIENT_SECRET GARDEN_IDENTITY_SOFTWARE_SUBJECT GARDEN_IDENTITY_SOFTWARE_SCOPES
export GARDEN_IDENTITY_SERVICE_CLIENT_ID GARDEN_IDENTITY_SERVICE_CLIENT_SECRET GARDEN_IDENTITY_SERVICE_SUBJECT GARDEN_IDENTITY_SERVICE_SCOPES

rendered=$(compose --project-name "$project" -f deploy/compose.identity-reference.yml config) || fail "compose configuration rendering failed"
printf '%s\n' "$rendered" | grep -Eq 'external_links:|^[[:space:]]+external:|container_name:|network_mode:' && fail "configuration references a shared or externally managed container resource"
printf '%s\n' "$rendered" | grep -Eq '^[[:space:]]+external:[[:space:]]*true' && fail "configuration references an external volume or network"
printf '%s\n' "$rendered" | grep -Eq '^volumes:' && ! printf '%s\n' "$rendered" | grep -Eq '^[[:space:]]{2}identity-signing:' && fail "unexpected top-level volume declaration"
existing_project=$(docker ps --all --filter "label=com.docker.compose.project=$project" --format '{{.ID}}') || fail "existing project lookup failed"
[ -z "$existing_project" ] || fail "generated project name already owns containers"
existing_volumes=$(docker volume ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}') || fail "existing project volume lookup failed"
[ -z "$existing_volumes" ] || fail "generated project name already owns volumes"

compose --project-name "$project" -f deploy/compose.identity-reference.yml up --detach --build database identity-provider || fail "compose startup failed"
started=1

issuer="http://127.0.0.1:$GARDEN_IDENTITY_PROVIDER_PORT"
wait_provider() {
  attempt=0
  while :; do
    discovery=$(curl --fail --silent --show-error --max-time 2 "$issuer/.well-known/openid-configuration" 2>/dev/null) || discovery=
    if [ -n "$discovery" ] && printf '%s' "$discovery" | grep -Fq "\"issuer\":\"$issuer\""; then
      return 0
    fi
    attempt=$((attempt + 1))
    [ "$attempt" -lt 40 ] || fail "identity provider did not become discoverable"
    sleep 1
  done
}

attempt=0
while ! compose --project-name "$project" -f deploy/compose.identity-reference.yml exec -T database psql -v ON_ERROR_STOP=1 -U garden_test -d garden_test -At -c 'SELECT 1' >/dev/null 2>&1; do
  attempt=$((attempt + 1))
  [ "$attempt" -lt 40 ] || fail "named synthetic database did not become ready"
  sleep 1
done
wait_provider

provider_container=$(compose --project-name "$project" -f deploy/compose.identity-reference.yml ps -q identity-provider) || fail "provider container lookup failed"
[ -n "$provider_container" ] || fail "provider container identity is unavailable"

GARDEN_REQUIRE_POSTGRES=1 \
GARDEN_TEST_DATABASE_URL="postgres://garden_test:synthetic-test-only@127.0.0.1:$GARDEN_IDENTITY_DB_PORT/garden_test?sslmode=disable" \
GARDEN_TEST_OIDC_ISSUER="$issuer" \
GARDEN_TEST_OIDC_RESTART_CONTAINER="$provider_container" \
GARDEN_TEST_OIDC_HUMAN_USERNAME="$GARDEN_IDENTITY_HUMAN_USERNAME" \
GARDEN_TEST_OIDC_HUMAN_PASSWORD="$GARDEN_IDENTITY_HUMAN_PASSWORD" \
GARDEN_TEST_OIDC_HUMAN_CLIENT_ID="$GARDEN_IDENTITY_HUMAN_CLIENT_ID" \
GARDEN_TEST_OIDC_HUMAN_REDIRECT_URI="$GARDEN_IDENTITY_HUMAN_REDIRECT_URI" \
GARDEN_TEST_OIDC_HUMAN_SUBJECT="$GARDEN_IDENTITY_HUMAN_SUBJECT" \
GARDEN_TEST_OIDC_SOFTWARE_CLIENT_ID="$GARDEN_IDENTITY_SOFTWARE_CLIENT_ID" \
GARDEN_TEST_OIDC_SOFTWARE_CLIENT_SECRET="$GARDEN_IDENTITY_SOFTWARE_CLIENT_SECRET" \
GARDEN_TEST_OIDC_SOFTWARE_SUBJECT="$GARDEN_IDENTITY_SOFTWARE_SUBJECT" \
GARDEN_TEST_OIDC_SERVICE_CLIENT_ID="$GARDEN_IDENTITY_SERVICE_CLIENT_ID" \
GARDEN_TEST_OIDC_SERVICE_CLIENT_SECRET="$GARDEN_IDENTITY_SERVICE_CLIENT_SECRET" \
GARDEN_TEST_OIDC_SERVICE_SUBJECT="$GARDEN_IDENTITY_SERVICE_SUBJECT" \
GARDEN_TEST_OIDC_RESTART_WAIT="$issuer" \
go test -count=1 -run '^TestSelfHostedIdentityReference$' -v ./tests/integration || fail "identity reference end-to-end test failed"

wait_provider
compose --project-name "$project" -f deploy/compose.identity-reference.yml exec -T database psql -v ON_ERROR_STOP=1 -U garden_test -d garden_test -At -c 'SELECT 1' >/dev/null || fail "named database was unavailable after restart"
printf '%s\n' "identity-reference verification passed with project $project"
