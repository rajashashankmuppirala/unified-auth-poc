#!/usr/bin/env bash
# Exercise Service B directly on the optional loopback port.
source "$(dirname "$0")/demo-lib.sh"

direct_host=${UAGP_DIRECT_HOST:-reports.uagp.localhost}
direct_port=${UAGP_DIRECT_PORT:-18082}
reports="http://$direct_host:$direct_port/service-b/api/reports"
direct_curl() {
    curl --noproxy '*' -sS --resolve "$direct_host:$direct_port:127.0.0.1" "$@"
}

# Exchange a real demo machine token from the backend runner. Keep both tokens out of output.
external=$(machine_token)
test -n "$external"
internal=$(printf '%s\n' "$external" |
    docker compose --profile tests run --rm --no-deps -T --entrypoint sh tests-private -ec '
        IFS= read -r subject
        wget -qO- --header="Content-Type: application/x-www-form-urlencoded" \
            --auth-no-challenge --user=api-gateway --password="$GATEWAY_EXCHANGE_SECRET" \
            --post-data="grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token=$subject&audience=service-b&scope=report:read" \
            http://auth.uagp.internal:9101/oauth2/token
    ' | json_field access_token)
test -n "$internal"

anonymous_status=$(direct_curl -o /dev/null -w '%{http_code}' "$reports")
external_status=$(direct_curl -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $external" "$reports")
internal_status=$(direct_curl -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $internal" "$reports")
printf 'Direct Service B without a token: HTTP %s\n' "$anonymous_status"
printf 'Direct Service B with an external Gateway-audience token: HTTP %s\n' "$external_status"
printf 'Direct Service B with an internal Service B token issued to api-gateway: HTTP %s\n' "$internal_status"
test "$anonymous_status" = 401 && test "$external_status" = 401 && test "$internal_status" = 200
