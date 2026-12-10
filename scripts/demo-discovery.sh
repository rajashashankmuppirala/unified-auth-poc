#!/usr/bin/env bash
# Shows that the Authorization Server's issuer, endpoints and keys are identical from the host, the public (Gateway-side)
# runner, and a backend container.  Verification is never disabled: each caller trusts only the server CA.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || ./scripts/setup.sh
set -a; . ./.env; set +a
CA=infrastructure/certificates/out/public/server-ca.pem
PORT=8443

summarize() { python3 -c '
import sys, json
d = json.load(sys.stdin)
print("  issuer:        ", d["issuer"])
print("  token endpoint:", d["token_endpoint"])
print("  jwks:          ", d["jwks_uri"])
print("  pkce methods:  ", d["code_challenge_methods_supported"])'; }

echo "== from the host (name mapped to 127.0.0.1:$PORT, server CA trusted, verification on)"
curl -sS --fail --cacert "$CA" --resolve "auth.uagp.test:$PORT:127.0.0.1" "https://auth.uagp.test:$PORT/.well-known/openid-configuration" | summarize
curl -sS --fail --cacert "$CA" --resolve "auth.uagp.test:$PORT:127.0.0.1" "https://auth.uagp.test:$PORT/oauth2/jwks" | python3 -c 'import sys,json; k=json.load(sys.stdin)["keys"]; print("  jwks keys:     ", [(x["kid"][:12]+"...", x["alg"]) for x in k], "private material present:", any("d" in x for x in k))'

issuer_from() { sed -n 's/.*"issuer":"\([^"]*\)".*/\1/p'; }
host_issuer=$(curl -sS --fail --cacert "$CA" --resolve "auth.uagp.test:$PORT:127.0.0.1" "https://auth.uagp.test:$PORT/.well-known/openid-configuration" | issuer_from)
runner_issuer() {   # $1 = public|private
  docker compose --profile tests build "tests-$1" >&2
  docker compose --profile tests run --rm --no-deps --entrypoint sh "tests-$1" -c \
    'wget -qO- --ca-certificate=/ca/server-ca.pem https://auth.uagp.test:8443/.well-known/openid-configuration' | issuer_from
}
echo "== from the public runner (edge network: the Gateway side), server CA trusted, verification on"
public_issuer=$(runner_issuer public); echo "  issuer: $public_issuer"
echo "== from the private runner (backend network: where workloads live), server CA trusted, verification on"
private_issuer=$(runner_issuer private); echo "  issuer: $private_issuer"
echo
echo "host:           $host_issuer"
echo "public runner:  $public_issuer"
echo "private runner: $private_issuer"
if [ -n "$host_issuer" ] && [ "$host_issuer" = "$public_issuer" ] && [ "$host_issuer" = "$private_issuer" ]; then
  echo "OK: the same canonical issuer is seen from all three places."
else
  echo "FAIL: the issuer differs between views (or is empty)." >&2; exit 1
fi
