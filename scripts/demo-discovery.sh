#!/usr/bin/env bash
# Verify that the host and both Docker networks see the same canonical issuer.
source "$(dirname "$0")/demo-lib.sh"
endpoint=/.well-known/openid-configuration
host_issuer=$(as_curl --fail "$AS$endpoint" | json_field issuer)
runner_issuer() {
    docker compose --profile tests build "tests-$1" >&2
    docker compose --profile tests run --rm --no-deps --entrypoint sh "tests-$1" \
        -c 'wget -qO- --ca-certificate=/edge-ca.pem https://auth.uagp.localhost:9444/.well-known/openid-configuration' | json_field issuer
}
public_issuer=$(runner_issuer public)
private_issuer=$(runner_issuer private)
printf 'Host: %s\nEdge: %s\nBackend: %s\n' "$host_issuer" "$public_issuer" "$private_issuer"
if [ -z "$host_issuer" ] || [ "$host_issuer" != "$public_issuer" ] || [ "$host_issuer" != "$private_issuer" ]; then
    echo "Discovery returned different issuers across the demo networks." >&2
    exit 1
fi
as_curl --fail "$AS/oauth2/jwks" | python3 -c 'import json, sys; keys=json.load(sys.stdin)["keys"]; assert keys and all("d" not in key for key in keys); print("JWKS exposes public signing keys only.")'
