#!/usr/bin/env bash
# scripts/demo.sh machine: an external machine client calls the API through the Gateway (flows 1 to 5), with the refusals.
source "$(dirname "$0")/demo-lib.sh"
say "1. client_credentials token for external-automation-client (report:read), from the Authorization Server"
T=$(machine_token); echo "access token: $(short "$T")"
say "2. GET /api/reports through the Gateway (it exchanges the token for a Service B token over mutual TLS)"
gw_curl -i -H "Authorization: Bearer $T" "$GW/api/reports" | grep -iE '^(HTTP|x-uagp-exchange|x-request-id|content-type)|^\[' | tr -d '\r'
gw_curl -H "Authorization: Bearer $T" "$GW/api/reports" | python3 -c "import sys,json; print('visible report ids:', [r['id'] for r in json.load(sys.stdin)])"
say "3. a private report is invisible to a machine (404), a write is refused (403), Service A is out of scope (403)"
for call in "GET /api/reports/rpt-alice-1" "POST /api/reports/generate" "GET /api/projects"; do
  set -- $call; printf '%-34s -> %s\n' "$call" "$(gw_curl -o /dev/null -w '%{http_code}' -X "$1" -H "Authorization: Bearer $T" -H 'Content-Type: application/json' -d '{"title":"x"}' "$GW$2")"
done
say "4. refusals: no token, a tampered token, a PAT-shaped string"
printf 'no token         -> %s\n' "$(gw_curl -o /dev/null -w '%{http_code} %header{www-authenticate}' "$GW/api/reports")"
printf 'tampered token   -> %s\n' "$(gw_curl -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${T%?}x" "$GW/api/reports")"
printf 'unknown PAT      -> %s\n' "$(gw_curl -o /dev/null -w '%{http_code}' -H "Authorization: Bearer pat_0123456789abcdef_$(printf 'A%.0s' $(seq 43))" "$GW/api/reports")"
