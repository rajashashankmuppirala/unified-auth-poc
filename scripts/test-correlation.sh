#!/usr/bin/env bash
# Correlation test (T093, AC-055): one identifier is visible in the Gateway, Authorization Server and service logs; an invalid one is replaced and never logged.
set -uo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || ./scripts/setup.sh
ids=integration-tests/target/correlation-ids.properties
rm -f "$ids"
docker compose --profile tests run --rm -e TEST_GROUPS=correlation tests-public 2>&1 | grep -E "Tests run:|BUILD|ERROR\]  |expected|but was" | sed 's/^\[[A-Z]*\] //' | cut -c1-200
[ -f "$ids" ] || { echo "FAIL: the test did not record its identifiers"; exit 1; }
get() { sed -n "s/^$1=//p" "$ids" | head -1; }
valid=$(get valid); generated=$(get generated); invalid=$(get invalid)
logs() { docker compose logs --no-color --no-log-prefix "$1" 2>&1; }
gw=$(logs api-gateway); as=$(logs authorization-server); tc=$(logs tomcat)
fail=0
check() { printf '%s' "$2" | grep -qF -- "$3" && echo "ok:   $1 log contains $4" || { echo "FAIL: $1 log does not contain $4"; fail=1; }; }
check Gateway "$gw" "rid=$valid" "the supplied id"
check "Authorization Server" "$as" "rid=$valid" "the supplied id (exchange request)"
check Tomcat "$tc" "rid=$valid" "the supplied id (service request)"
check Gateway "$gw" "rid=$generated" "the replacement id"
check Tomcat "$tc" "rid=$generated" "the replacement id"
for name in "Gateway:$gw" "Authorization Server:$as" "Tomcat:$tc"; do
  if printf '%s' "${name#*:}" | grep -qF -- "$invalid"; then echo "FAIL: ${name%%:*} log contains the invalid identifier"; fail=1; else echo "ok:   ${name%%:*} log never contains the invalid identifier"; fi
done
[ $fail -eq 0 ] && echo "CORRELATION CHECK PASSED" || echo "CORRELATION CHECK FAILED"
exit $fail
