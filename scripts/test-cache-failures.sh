#!/usr/bin/env bash
# Token cache under dependency failure (T174, SEC-005, AC-045). Only meaningful with the cache ON (UAGP_CACHE=true). THIS SCRIPT stops, pauses and restores the Authorization Server;
# the tagged tests warm the cache first and then only observe that nothing cached is served while the source cannot be confirmed.
set -uo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || ./scripts/setup.sh
if [ "${UAGP_CACHE:-false}" != true ]; then echo "cache is off: nothing to check (start with UAGP_CACHE=true)"; exit 0; fi
as=uagp-http-authorization-server-1
status=0
run() {
  echo "--- tests tagged $1"
  docker compose --profile tests run --rm -e TEST_GROUPS="$1" tests-public -Dit.test=CacheDependencyFailureIT 2>&1 | grep -E "Tests run:|BUILD|ERROR\]  |expected|but was" | sed 's/^\[[A-Z]*\] //' | cut -c1-200
  [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
}
wait_healthy() { for _ in $(seq 1 90); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" = healthy ] && return 0; sleep 2; done; echo "FAIL: $1 did not become healthy"; status=1; return 1; }
restore() { docker compose unpause authorization-server >/dev/null 2>&1 || true; docker compose start authorization-server >/dev/null 2>&1 || true; wait_healthy "$as" || true; }
trap restore EXIT
wait_healthy "$as"
run cache-prepare
echo "=== Authorization Server STOPPED (cache warm)"
docker compose stop authorization-server >/dev/null
run cache-down
docker compose start authorization-server >/dev/null; wait_healthy "$as"
run cache-prepare
echo "=== Authorization Server PAUSED (cache warm; accepts connections, never answers)"
docker compose pause authorization-server >/dev/null
run cache-slow
docker compose unpause authorization-server >/dev/null; wait_healthy "$as"
echo "=== restored"
run cache-recovered
[ "$status" -eq 0 ] && echo "CACHE FAILURE TESTS PASSED" || echo "CACHE FAILURE TESTS FAILED"
exit $status
