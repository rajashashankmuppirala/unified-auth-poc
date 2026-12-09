#!/usr/bin/env bash
# scripts/demo.sh pat: create a restricted PAT as a signed-in human, use it, list it, revoke it, show the refusal (flows 6 to 10).
source "$(dirname "$0")/demo-lib.sh"
say "6. alice signs in (Authorization Code with PKCE) and asks for scopes including pat:manage"
U=$(user_token alice "$USER_ALICE_PASSWORD" "openid project:read project:write report:read pat:manage"); echo "access token: $(short "$U")"
say "creating a PAT limited to project:read and report:read (the value is shown once)"
R=$(gw_curl -X POST -H "Authorization: Bearer $U" -H 'Content-Type: application/json' -d "{\"name\":\"demo-$(date +%s)\",\"scopes\":[\"project:read\",\"report:read\"]}" "$GW/api/pats")
PAT=$(printf '%s' "$R" | json_field token); ID=$(printf '%s' "$R" | json_field id)
echo "PAT: $PAT"; echo "id:  $ID"
say "7/8. the same API with the PAT and with the OAuth token give identical answers and an identical downstream identity"
for p in /api/projects /api/reports; do
  a=$(gw_curl -H "Authorization: Bearer $U" "$GW$p" | md5 2>/dev/null || gw_curl -H "Authorization: Bearer $U" "$GW$p" | md5sum)
  b=$(gw_curl -H "Authorization: Bearer $PAT" "$GW$p" | md5 2>/dev/null || gw_curl -H "Authorization: Bearer $PAT" "$GW$p" | md5sum)
  [ "$a" = "$b" ] && echo "$p: PAT and OAuth responses are identical" || echo "$p: DIFFER"
done
echo "downstream view with the PAT:"; gw_curl -H "Authorization: Bearer $PAT" "$GW/api/demo/context" | python3 -m json.tool
printf 'PAT write attempt (not in its scopes) -> %s\n' "$(gw_curl -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $PAT" -H 'Content-Type: application/json' -d '{"name":"x"}' "$GW/api/projects")"
printf 'PAT managing PATs                     -> %s\n' "$(gw_curl -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $PAT" "$GW/api/pats")"
say "listing: metadata only, never the value or a hash"
# Keep reading after the display limit so pipefail cannot interrupt revocation.
gw_curl -H "Authorization: Bearer $U" "$GW/api/pats" | python3 -m json.tool | grep -E '"(id|name|lookupId|scopes|status)"|^\s+"(project|report)' | sed -n '1,12p'
say "9. revoke"; printf 'DELETE /api/pats/%s -> %s\n' "$ID" "$(gw_curl -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $U" "$GW/api/pats/$ID")"
say "10. the next attempt with the revoked PAT"
gw_curl -i -H "Authorization: Bearer $PAT" "$GW/api/projects" | grep -iE '^(HTTP|www-authenticate)' | tr -d '\r'
