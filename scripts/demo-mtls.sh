#!/usr/bin/env bash
# scripts/demo.sh mtls: Tomcat and the private Authorization Server listener accept the api-gateway workload certificate and refuse the others (T095).
set -uo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || ./scripts/setup.sh
set -a; . ./.env; set +a
NET=$(docker inspect uagp-tomcat-1 --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}')
CERTS="$PWD/infrastructure/certificates/out"
TOMCAT=https://tomcat.uagp.internal:8443/service-a/api/projects
PRIV=https://auth.uagp.internal:9443/oauth2/token
# curl on the backend network, trusting only the server CA; the client certificate is the only thing that changes between cases
c() { docker run --rm --network "$NET" -v "$CERTS/tests:/c:ro" -v "$CERTS/public:/ca:ro" curlimages/curl:latest -sS -m 8 --cacert /ca/server-ca.pem "$@"; }
case_() { # $1 label  $2 p12  $3 url  [extra curl args]
  local label=$1 p12=$2 url=$3; shift 3
  local out rc
  if [ "$p12" = none ]; then out=$(c -o /dev/null -w '%{http_code}' "$@" "$url" 2>&1); rc=$?
  else out=$(c --cert-type P12 --cert "/c/$p12:$KEYSTORE_PASSWORD" -o /dev/null -w '%{http_code}' "$@" "$url" 2>&1); rc=$?; fi
  if [ $rc -eq 0 ]; then printf '%-52s -> TLS accepted, HTTP %s\n' "$label" "$out"; else printf '%-52s -> REFUSED at the handshake (curl exit %s)\n' "$label" "$rc"; fi
}
echo "== Tomcat (service-a), mutual TLS required; an accepted handshake without a token is then a 401 from the service"
case_ "api-gateway certificate (workload CA, registered)" api-gateway.p12 "$TOMCAT"
case_ "service-b certificate (workload CA, other workload)"  service-b.p12 "$TOMCAT"
case_ "intruder certificate (workload CA, unregistered)"      intruder.p12 "$TOMCAT"
case_ "no client certificate"                                  none "$TOMCAT"
case_ "rogue certificate (untrusted CA)"                        rogue.p12 "$TOMCAT"
case_ "expired certificate"                                     expired.p12 "$TOMCAT"
echo
echo "== Authorization Server private listener, token endpoint (tls_client_auth by exact subject DN)"
case_ "api-gateway certificate, client_id=api-gateway"          api-gateway.p12 "$PRIV" -d grant_type=client_credentials -d client_id=api-gateway
case_ "intruder certificate claiming client_id=api-gateway"     intruder.p12 "$PRIV" -d grant_type=client_credentials -d client_id=api-gateway
case_ "service-b certificate claiming client_id=api-gateway"    service-b.p12 "$PRIV" -d grant_type=client_credentials -d client_id=api-gateway
case_ "no client certificate"                                   none "$PRIV" -d grant_type=client_credentials
echo
echo "Note: 'TLS accepted, HTTP 401/400' means the workload CA vouched for the certificate; the service or Authorization Server then decides by identity (the intruder and service-b cases are refused at that second step, with a token or a DN check)."
