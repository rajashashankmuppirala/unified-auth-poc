#!/usr/bin/env bash
# scripts/demo.sh negative: things that must be REFUSED, each with the status it gets. Real tokens, real requests; secrets are never printed.
source "$(dirname "$0")/demo-lib.sh"
show() { printf '  %-72s -> %s\n' "$1" "$2"; }
code() { gw_curl -o /dev/null -w '%{http_code}' "$@"; }
FAKE_PAT="pa""t_0123456789abcdef_$(printf 'A%.0s' {1..43})"   # well-formed but never issued; assembled so no token-shaped literal is stored
say "Obtaining credentials: alice (USER), victor (VIEWER), and a PAT limited to project:read"
A=$(user_token_json alice "$USER_ALICE_PASSWORD" "openid project:read project:write report:read pat:manage"); AT=$(printf '%s' "$A" | json_field access_token); ID=$(printf '%s' "$A" | json_field id_token)
V=$(user_token victor "$USER_VICTOR_PASSWORD" "openid project:read report:read")
CREATED=$(gw_curl -X POST -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' -d "{\"name\":\"neg-$(date +%s)\",\"scopes\":[\"project:read\"]}" "$GW/api/pats")
PAT=$(printf '%s' "$CREATED" | json_field token); PATID=$(printf '%s' "$CREATED" | json_field id)
say "Credentials that must not work (401, or 400 for a malformed request; never a redirect to a login page)"
show "no credential"                                         "$(code "$GW/api/projects")"
show "garbage bearer value"                                  "$(code -H 'Authorization: Bearer garbage' "$GW/api/projects")"
show "access token with its last characters altered (signature)" "$(code -H "Authorization: Bearer ${AT%????}AAAA" "$GW/api/projects")"
show "an ID token used as an API credential"                 "$(code -H "Authorization: Bearer $ID" "$GW/api/projects")"
show "a PAT with a wrong secret part"                        "$(code -H "Authorization: Bearer $FAKE_PAT" "$GW/api/projects")"
show "two Authorization headers"                             "$(code -H "Authorization: Bearer $AT" -H "Authorization: Bearer $AT" "$GW/api/projects")"
say "Authenticated but not permitted (403)"
show "viewer tries to create a project"                      "$(code -X POST -H "Authorization: Bearer $V" -H 'Content-Type: application/json' -d '{"name":"x","visibility":"PRIVATE"}' "$GW/api/projects")"
show "PAT limited to project:read tries to create one"       "$(code -X POST -H "Authorization: Bearer $PAT" -H 'Content-Type: application/json' -d '{"name":"x","visibility":"PRIVATE"}' "$GW/api/projects")"
show "PAT tries to create another PAT"                       "$(code -X POST -H "Authorization: Bearer $PAT" -H 'Content-Type: application/json' -d '{"name":"y","scopes":["project:read"]}' "$GW/api/pats")"
show "ordinary user calls an administrator operation"        "$(code -X POST -H "Authorization: Bearer $AT" "$GW/api/admin/projects/prj-alice-1/archive")"
show "a path that is not in the route table"                 "$(code -H "Authorization: Bearer $AT" "$GW/api/internal/reports/rebuild")"
say "Spoofed identity headers change nothing: the principal is the one in the token"
who=$(gw_curl -H "Authorization: Bearer $AT" -H 'X-User-Id: usr_00000000-0000-0000-0000-000000000004' -H 'X-Principal: carol' -H 'X-Scope: project:admin' -H 'X-Audience: service-b' "$GW/api/demo/context" | json_field principalId)
show "X-User-Id: <carol's id>, X-Principal: carol, X-Scope: project:admin" "principalId stays $who (alice is ...0001)"
say "Revocation takes effect on the very next request"
show "PAT before revoking"                                   "$(code -H "Authorization: Bearer $PAT" "$GW/api/projects")"
gw_curl -o /dev/null -X DELETE -H "Authorization: Bearer $AT" "$GW/api/pats/$PATID"
show "the same PAT after revoking it"                        "$(code -H "Authorization: Bearer $PAT" "$GW/api/projects")"
as_curl -o /dev/null -d client_id=spa-app-a -d "token=$AT" "$AS/oauth2/revoke"
show "access token after its client revoked it"              "$(code -H "Authorization: Bearer $AT" "$GW/api/projects")"
say "Unsafe redirect and PKCE mistakes at the Authorization Server (no code is issued)"
show "redirect_uri not registered for the client"            "$(as_curl -o /dev/null -w '%{http_code}' "$AS/oauth2/authorize?response_type=code&client_id=spa-app-a&redirect_uri=https://evil.example/cb&scope=openid&code_challenge=x&code_challenge_method=S256")"
show "public client without PKCE"                            "$(as_curl -o /dev/null -w '%{http_code} %{redirect_url}' "$AS/oauth2/authorize?response_type=code&client_id=spa-app-a&redirect_uri=https://app-a.uagp.localhost:9444/callback&scope=openid" | sed 's/?.*error=/ error=/;s/&.*//')"
