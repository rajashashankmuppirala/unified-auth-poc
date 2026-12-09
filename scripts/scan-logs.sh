#!/usr/bin/env bash
# Credential leak scan of every container's log (T180, AC-046, SEC-006). Looks for: JWT shapes, PAT shapes, bearer values, PEM blocks, authorization codes and ID-token hints in a query,
# session cookie values, and the VALUE of every secret in .env. It prints WHERE (service, kind) and HOW MANY, never the matched text. Run it after the suites so the logs hold real traffic.
#   scripts/scan-logs.sh              scan the running stack's logs
#   scripts/scan-logs.sh --self-test  prove the scanner: planted values of every kind must be found, clean text must not
set -uo pipefail
cd "$(dirname "$0")/.."
# kind|extended regex
PATTERNS=(
  'JWT|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}'
  'PAT|pat_[0-9a-f]{16}_[A-Za-z0-9_-]{20,}'
  'bearer value|[Bb]earer [A-Za-z0-9._~+/=-]{20,}'
  'PEM block|-----BEGIN [A-Z ]+-----'
  'authorization code in a query|[?&]code=[A-Za-z0-9_-]{20,}'
  'id_token_hint in a query|[?&]id_token_hint='
  'session cookie value|(uagp-(bff|as)|JSESSIONID|SESSION)=[A-Za-z0-9_-]{16,}'
)
count_matches() { grep -cE -- "$2" <<<"$1" || true; }

if [ "${1:-}" = "--self-test" ]; then
  jwt="ey""JhbGciOiJSUzI1NiJ9.ey""JzdWIiOiJ4In0.c2lnbmF0dXJl"; pat="pa""t_0123456789abcdef_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  planted=("token $jwt" "value $pat" "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123" "-----""BEGIN PRIVATE KEY-----" "GET /cb?code=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123&state=x" "GET /bye?id_token_hint=abc" "Set-Cookie: uagp-bff=ABCDEFGHIJKLMNOPQRSTUV")
  clean="event=authentication outcome=success service=api-gateway principal=usr_1 detail=mechanism=pat; GET /api/projects -> 200; code review done"
  ok=0
  for i in "${!PATTERNS[@]}"; do
    kind=${PATTERNS[$i]%%|*}; re=${PATTERNS[$i]#*|}
    [ "$(count_matches "${planted[$i]}" "$re")" -ge 1 ] || { echo "SELF-TEST FAILED: planted '$kind' was not found"; ok=1; }
    [ "$(count_matches "$clean" "$re")" -eq 0 ] || { echo "SELF-TEST FAILED: clean text matched '$kind'"; ok=1; }
  done
  secret="Planted-Secret-Value-9876"; [ "$(grep -cF -- "$secret" <<<"x $secret y")" -ge 1 ] || { echo "SELF-TEST FAILED: planted secret value not found"; ok=1; }
  [ $ok -eq 0 ] && echo "SELF-TEST PASSED: the scanner finds a planted value of each of ${#PATTERNS[@]} credential kinds and a secret value, and nothing in clean text"
  exit $ok
fi

[ -f .env ] || { echo ".env missing"; exit 1; }
set -a; . ./.env; set +a
services=$(docker compose ps --services 2>/dev/null)
fail=0
for s in $services; do
  logs=$(docker compose logs --no-color "$s" 2>/dev/null)
  for entry in "${PATTERNS[@]}"; do
    kind=${entry%%|*}; re=${entry#*|}
    n=$(count_matches "$logs" "$re")
    if [ "${n:-0}" -gt 0 ]; then echo "LEAK  $s: $n line(s) match '$kind'"; fail=1; fi
  done
  for key in GATEWAY_EXCHANGE_SECRET SERVICE_A_CLIENT_SECRET BFF_CLIENT_SECRET AUTOMATION_CLIENT_SECRET KEYCLOAK_AS_CLIENT_SECRET PAT_HASH_KEY MANAGEMENT_PASSWORD USER_ALICE_PASSWORD USER_BOB_PASSWORD USER_VICTOR_PASSWORD USER_CAROL_PASSWORD USER_DANA_PASSWORD; do
    val=${!key:-}; [ -n "$val" ] || continue
    n=$(grep -cF -- "$val" <<<"$logs" || true)
    if [ "${n:-0}" -gt 0 ]; then echo "LEAK  $s: the value of $key appears in $n log line(s)"; fail=1; fi
  done
done
[ $fail -eq 0 ] && echo "LOG SCAN PASSED: no credential shape and no secret value in any container log" || echo "LOG SCAN FAILED"
exit $fail
