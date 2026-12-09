#!/usr/bin/env bash
# scripts/demo.sh binding (T153, FR-036, UC-17): an internal token presented with the key pair that requested it, and with another key pair of the SAME identity.
# Works in either mode and says which one it found. Real tokens, real certificates; secrets are never printed, tokens are shown shortened.
source "$(dirname "$0")/demo-lib.sh"
NET=$(docker inspect uagp-tomcat-1 --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}')
CERTS="$PWD/infrastructure/certificates/out"
c() { docker run --rm --network "$NET" -v "$CERTS/tests:/c:ro" -v "$CERTS/public:/ca:ro" curlimages/curl:latest -sS -m 8 --cacert /ca/server-ca.pem "$@"; }
cert_c() { local p12=$1; shift; c --cert-type P12 --cert "/c/$p12:$KEYSTORE_PASSWORD" "$@"; }
thumb() { # thumbprint (x5t#S256) of the leaf certificate for the key in a keystore
  docker run --rm -v "$CERTS/tests:/c:ro" -e PW="$KEYSTORE_PASSWORD" -e F="$1" eclipse-temurin:21-jre sh -c '
    keytool -exportcert -rfc -alias "$(keytool -list -storepass "$PW" -keystore /c/$F 2>/dev/null | awk -F, "/PrivateKeyEntry/{print \$1}")" -storepass "$PW" -keystore /c/$F 2>/dev/null | openssl x509 -outform der 2>/dev/null | openssl dgst -sha256 -binary | openssl base64 -A | tr "+/" "-_" | tr -d "="' 2>/dev/null
}
claims() { python3 -c 'import sys,json,base64; t=sys.stdin.read().strip().split(".")[1]; print(json.dumps(json.loads(base64.urlsafe_b64decode(t+"="*(-len(t)%4))), indent=2))'; }
exchange_with() { # $1 p12  $2 subject token  -> internal token for service-a
  cert_c "$1" -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange -d client_id=api-gateway -d "subject_token=$2" \
    -d subject_token_type=urn:ietf:params:oauth:token-type:access_token -d audience=service-a -d scope=project:read https://auth.uagp.internal:9443/oauth2/token | json_field access_token
}
status() { cert_c "$1" -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $2" https://tomcat.uagp.internal:8443/service-a/api/projects 2>&1 || true; }

say "1. alice signs in (Authorization Code with PKCE)"
U=$(user_token alice "$USER_ALICE_PASSWORD" "openid project:read"); echo "external token: $(short "$U")"
say "2. the Gateway's certificate exchanges it for an internal token addressed to service-a"
T=$(exchange_with api-gateway.p12 "$U"); echo "internal token: $(short "$T")"
CNF=$(printf '%s' "$T" | python3 -c 'import sys,json,base64; t=sys.stdin.read().strip().split(".")[1]; print(json.loads(base64.urlsafe_b64decode(t+"="*(-len(t)%4))).get("cnf",{}).get("x5t#S256",""))')
if [ -n "$CNF" ]; then MODE=bound; echo "MODE: certificate-bound. The token carries cnf.x5t#S256 = $CNF"; echo "      gateway certificate thumbprint        = $(thumb api-gateway.p12)"; echo "      second key pair (same identity) thumb = $(thumb api-gateway-2.p12)"
else MODE=unbound; echo "MODE: unbound (bearer over mutual TLS). The token has NO cnf claim."; fi
say "3. the same token presented to Tomcat (mutual TLS) with different certificates"
printf '  api-gateway.p12   (the key pair that asked for the token)        -> HTTP %s\n' "$(status api-gateway.p12 "$T")"
printf '  api-gateway-2.p12 (SAME identity, a different key pair)          -> HTTP %s\n' "$(status api-gateway-2.p12 "$T")"
printf '  service-a.p12     (another registered workload)                  -> HTTP %s\n' "$(status service-a.p12 "$T")"
printf '  intruder.p12      (trusted CA, unregistered workload)            -> HTTP %s\n' "$(status intruder.p12 "$T")"
say "4. what this shows"
cat <<TXT
  mutual TLS (always on):   the connection must present a workload-CA certificate whose IDENTITY is the one registered for the token's client.
                            Wrong identity -> 403. This is transport authentication; a token is still a bearer credential here.
  bound tokens (this demo:  $MODE): the token also names the KEY (cnf.x5t#S256). In bound mode a second key pair with the same identity is refused (403);
                            in unbound mode it is accepted (200), because only the identity was proven.
  Switch mode:              UAGP_BINDING=true docker compose up -d --wait     (and back with UAGP_BINDING=false)
TXT
