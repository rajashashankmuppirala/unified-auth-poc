#!/usr/bin/env bash
# Outage tests (T090, AC-045, AC-071). THIS SCRIPT, not a container, stops, pauses and restores services on the host; the tagged tests only observe.
# Sequence: prepare credentials -> AS stopped -> AS paused (slow) -> AS stopped + Gateway restarted (cold keys) -> restore -> recovered.
set -uo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || ./scripts/setup.sh
as=uagp-edge-authorization-server-1
status=0
run() { # $1 = test group
  echo "--- tests tagged $1"
  docker compose --profile tests run --rm -e TEST_GROUPS="$1" tests-public 2>&1 | grep -E "Tests run:|BUILD|ERROR\]  |expected|but was" | sed 's/^\[[A-Z]*\] //' | cut -c1-200
  [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
}
wait_healthy() { # $1 = container
  for _ in $(seq 1 90); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" = healthy ] && return 0; sleep 2; done
  echo "FAIL: $1 did not become healthy"; status=1; return 1
}
restore() {
  docker compose unpause authorization-server >/dev/null 2>&1 || true
  docker compose start authorization-server >/dev/null 2>&1 || true
  wait_healthy "$as" || true
}
trap restore EXIT

wait_healthy "$as"
run outage-prepare

echo "=== Authorization Server STOPPED"
docker compose stop authorization-server >/dev/null
run outage-down
docker compose start authorization-server >/dev/null; wait_healthy "$as"

echo "=== Authorization Server PAUSED (accepts connections, never answers)"
docker compose pause authorization-server >/dev/null
run outage-slow
docker compose unpause authorization-server >/dev/null; wait_healthy "$as"

echo "=== Authorization Server STOPPED and Gateway RESTARTED (no cached keys)"
docker compose stop authorization-server >/dev/null
docker compose restart api-gateway >/dev/null
for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' uagp-edge-api-gateway-1)" = healthy ] && break; sleep 2; done
run outage-cold
docker compose start authorization-server >/dev/null; wait_healthy "$as"

echo "=== everything restored"
run outage-recovered
[ "$status" -eq 0 ] && echo "OUTAGE TESTS PASSED" || echo "OUTAGE TESTS FAILED"
exit $status
