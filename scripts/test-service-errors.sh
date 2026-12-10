#!/usr/bin/env bash
# Service-to-service failure mapping (T142, FR-065, AC-081). THIS SCRIPT stops, pauses and restores the Authorization Server; the tagged tests only observe.
# Service A is called directly with the Gateway's certificate, so the Gateway's own dependence on the Authorization Server cannot hide Service A's behaviour.
set -uo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || ./scripts/setup.sh
as=uagp-edge-authorization-server-1
status=0
run() { # $1 = test group
  echo "--- tests tagged $1"
  docker compose --profile tests run --rm -e TEST_GROUPS="$1" tests-cross -Dit.test=ServiceCallErrorsIT 2>&1 | grep -E "Tests run:|BUILD|ERROR\]  |expected|but was" | sed 's/^\[[A-Z]*\] //' | cut -c1-200
  [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
}
wait_healthy() {
  for _ in $(seq 1 90); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" = healthy ] && return 0; sleep 2; done
  echo "FAIL: $1 did not become healthy"; status=1; return 1
}
restore() { docker compose unpause authorization-server >/dev/null 2>&1 || true; docker compose start authorization-server >/dev/null 2>&1 || true; wait_healthy "$as" || true; }
trap restore EXIT

wait_healthy "$as"
run svc-prepare
echo "=== Authorization Server STOPPED"
docker compose stop authorization-server >/dev/null
run svc-down
docker compose start authorization-server >/dev/null; wait_healthy "$as"
run svc-prepare            # credentials are short-lived: mint fresh ones for the next case
echo "=== Authorization Server PAUSED (accepts connections, never answers)"
docker compose pause authorization-server >/dev/null
run svc-slow
docker compose unpause authorization-server >/dev/null; wait_healthy "$as"
echo "=== everything restored"
run svc-recovered
[ "$status" -eq 0 ] && echo "SERVICE ERROR TESTS PASSED" || echo "SERVICE ERROR TESTS FAILED"
exit $status
