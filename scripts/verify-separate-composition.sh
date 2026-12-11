#!/bin/sh
set -eu
# Reuses the disposable identity/PostgreSQL fixture; the opt-in test creates
# separately named synthetic Ledger and participant Compose projects and
# volumes, then removes only those exact resources. Never use real Garden data.
export GARDEN_TEST_SEPARATE_COMPOSE=1
exec "$(dirname "$0")/verify-identity-reference.sh"
