#!/usr/bin/env bash
# scripts/demo.sh bff: BFF mode from the command line, with a cookie jar standing in for the browser. Needs the stack started with UAGP_BFF=true.
source "$(dirname "$0")/demo-lib.sh"
BFF=https://bff.uagp.localhost:9444
bff_curl() { curl -sS --cacert "$EDGE_CA" --resolve "bff.uagp.localhost:9444:127.0.0.1" --resolve "auth.uagp.localhost:$AS_PORT:127.0.0.1" -H 'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' "$@"; }
JAR=$(mktemp); trap 'rm -f "$JAR"' EXIT
loc() { tr -d '\r' | sed -n 's/^[Ll]ocation: //p'; }
remap() { sed "s#https://auth.uagp.localhost:9444#$AS#"; }
[ "$(bff_curl -o /dev/null -w '%{http_code}' "$BFF/bff/session")" = 200 ] || { echo "BFF mode is not enabled. Start with:  UAGP_BFF=true scripts/start.sh"; exit 3; }
say "1. Anonymous: the session API answers JSON, never a redirect"
bff_curl -c "$JAR" -b "$JAR" "$BFF/bff/session"; echo
printf 'GET /ui-api/projects without a session -> %s\n' "$(bff_curl -o /dev/null -w '%{http_code} (redirect: %{redirect_url})' "$BFF/ui-api/projects")"
say "2. Sign in: the Gateway (a confidential client) runs Authorization Code with PKCE; this script only follows the browser redirects"
authz=$(bff_curl -c "$JAR" -b "$JAR" -o /dev/null -D - "$BFF/oauth2/authorization/uagp" | loc)
echo "redirect to the Authorization Server: $(printf '%s' "$authz" | sed 's/?.*code_challenge=[^&]*/?...code_challenge=<hidden>/; s/state=[^&]*/state=<hidden>/; s/nonce=[^&]*/nonce=<hidden>/')"
bff_curl -c "$JAR" -b "$JAR" -o /dev/null "$(printf '%s' "$authz" | remap)"
csrf=$(bff_curl -c "$JAR" -b "$JAR" "$AS/login" | sed -n 's/.*name="_csrf"[^>]*value="\([^"]*\)".*/\1/p' | head -1)
next=$(bff_curl -c "$JAR" -b "$JAR" -o /dev/null -D - --data-urlencode "username=alice" --data-urlencode "password=$USER_ALICE_PASSWORD" --data-urlencode "_csrf=$csrf" "$AS/login" | loc)
cb=$(bff_curl -c "$JAR" -b "$JAR" -o /dev/null -D - "$(printf '%s' "$next" | remap)" | loc)
done_hdr=$(bff_curl -c "$JAR" -b "$JAR" -o /dev/null -D - "$cb")
echo "callback handled by the Gateway; the browser receives only cookies:"
printf '%s\n' "$done_hdr" | tr -d '\r' | grep -i '^set-cookie' | sed 's/=[^;]*/=<value hidden>/'
say "3. The session: identity and permissions, never a token"
bff_curl -c "$JAR" -b "$JAR" "$BFF/bff/session" | python3 -m json.tool
say "4. API calls through the session (same routes and rules as /api/**)"
printf 'GET  /ui-api/projects -> %s\n' "$(bff_curl -b "$JAR" -o /dev/null -w '%{http_code}' "$BFF/ui-api/projects")"
tok=$(awk '$6=="XSRF-TOKEN"{print $7}' "$JAR")
body='{"name":"bff-demo-'$(date +%s)'","visibility":"PRIVATE"}'
printf 'POST /ui-api/projects, no CSRF header          -> %s\n' "$(bff_curl -b "$JAR" -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d "$body" "$BFF/ui-api/projects")"
printf 'POST /ui-api/projects, wrong CSRF header       -> %s\n' "$(bff_curl -b "$JAR" -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H 'X-XSRF-TOKEN: guess' -d "$body" "$BFF/ui-api/projects")"
printf 'POST /ui-api/projects, matching CSRF header    -> %s\n' "$(bff_curl -b "$JAR" -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H "X-XSRF-TOKEN: $tok" -d "$body" "$BFF/ui-api/projects")"
sess=$(awk '$6=="__Host-uagp-bff"{print $7}' "$JAR")
printf 'GET  /api/projects with ONLY the session cookie -> %s (the bearer API never reads cookies)\n' "$(bff_curl -o /dev/null -w '%{http_code}' -H "Cookie: __Host-uagp-bff=$sess" "$BFF/api/projects")"
say "5. Logout: server-side tokens revoked, session ended, old cookie useless"
link=$(bff_curl -b "$JAR" -c "$JAR" -X POST -H "X-XSRF-TOKEN: $tok" "$BFF/bff/logout" | python3 -c 'import sys,json; print(json.load(sys.stdin)["centralLogoutUrl"])')
echo "central logout link (one use, 60 s, opaque): ${link%%=*}=<ticket>"
printf 'the old cookie now -> %s\n' "$(bff_curl -H "Cookie: __Host-uagp-bff=$sess" "$BFF/bff/session")"
