#!/usr/bin/env bash
# SPIKE 4b (throwaway, T026): actuator health for a WAR in the external Tomcat, and whether a separate
# management port (management.server.port) is honoured there. Needs: images built, WARs built, certificates.
set -euo pipefail
cd "$(dirname "$0")/../.."
set -a; . ./.env; set +a
OUT=$PWD/infrastructure/certificates/out
NET=uagp-spike4b; C=uagp-spike4b-tomcat
cleanup() { docker rm -f $C >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true; rm -f /tmp/Dockerfile.spike4b; }
trap cleanup EXIT; cleanup
cat > /tmp/Dockerfile.spike4b <<'DF'
FROM uagp-tomcat
USER root
COPY sample-service-a/target/service-a.war /usr/local/tomcat/webapps/service-a.war
USER tomcat
DF
docker build -q -f /tmp/Dockerfile.spike4b -t uagp-tomcat-spike4b . >/dev/null
docker network create $NET >/dev/null
curl_c() { docker run --rm --network $NET -v "$OUT":/o:ro curlimages/curl:latest -sS --max-time 8 --cacert /o/public/server-ca.pem --cert /o/gateway/client.p12:"$KEYSTORE_PASSWORD" --cert-type P12 "$@"; }
variant() { # $1 label  $2 extra CATALINA_OPTS
  docker rm -f $C >/dev/null 2>&1 || true
  echo; echo "################ VARIANT: $1"
  docker run -d --name $C --network $NET --network-alias tomcat.uagp.internal -e KEYSTORE_PASSWORD \
    -e CATALINA_OPTS="-Dmanagement.endpoints.web.exposure.include=health $2" -v "$OUT/tomcat":/certs:ro uagp-tomcat-spike4b >/dev/null
  LOGS=""
  for i in $(seq 1 60); do   # capture first: `docker logs | grep -q` under pipefail races on SIGPIPE
    LOGS=$(docker logs $C 2>&1 || true)
    case "$LOGS" in *"Started ProjectsApplication"*) break ;; *"Unable to create"*|*"NoClassDefFoundError"*) break ;; esac
    sleep 1
  done
  echo "== did the application start?"
  case "$LOGS" in *"Started ProjectsApplication"*) echo "STARTED" ;; *) echo "NOT STARTED"; echo "$LOGS" | grep -E "Caused by|IllegalState" | tail -3 | cut -c1-300 ;; esac
  PASS=$(echo "$LOGS" | sed -n 's/.*Using generated security password: //p' | head -1 || true)
  echo "== health, no credentials:"; curl_c -w " HTTP %{http_code}\n" https://tomcat.uagp.internal:8443/service-a/actuator/health || true
  if [ -n "${PASS:-}" ]; then echo "== health, generated development credential:"; curl_c -u "user:$PASS" -w " HTTP %{http_code}\n" https://tomcat.uagp.internal:8443/service-a/actuator/health || true; fi
  echo "== listeners:"; docker exec $C sh -c 'awk "NR>1 && \$4==\"0A\" {print \$2}" /proc/net/tcp /proc/net/tcp6' | sort -u | while read a; do ip=${a%%:*}; printf "  %s:%d\n" "$ip" $((16#${a##*:})); done
  echo "== management-related log lines:"; echo "$LOGS" | grep -i "management" | cut -c1-200 | head -3 || true
}
variant "management.server.port=9001 set" "-Dmanagement.server.port=9001"
variant "no separate management port (control)" ""
