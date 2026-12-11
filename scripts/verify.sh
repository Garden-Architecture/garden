#!/bin/sh
set -eu
if [ "${GARDEN_DEV_ENV_ACTIVE:-}" != 1 ]; then
 exec python3 "$(dirname "$0")/with-dev-storage.py" -- "$0" "$@"
fi
# The database suite launches the live TypeScript service tests itself; running
# the standalone unit suite alone deliberately skips those live tests.
for tool in age age-keygen; do
 command -v "$tool" >/dev/null 2>&1 || { echo "Required verification prerequisite '$tool' is unavailable." >&2; exit 1; }
done
npm run typecheck --prefix components/registry
npm run build --prefix components/registry
npm test --prefix components/registry
python3 -m unittest discover -s tests
GARDEN_TEST_RESTORE_SCRIPT=1 python3 -m unittest tests.test_synthetic_restore
GARDEN_TEST_RESTORE_SCRIPT=1 python3 -m unittest tests.test_schema_upgrade
./scripts/verify-postgres.sh
./scripts/verify-identity-reference.sh
exec ./scripts/synthetic-garden.sh
