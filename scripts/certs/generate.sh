#!/usr/bin/env bash
# Development certificate generation with keytool only (T015, FR-059). Runs in a container (see
# infrastructure/certificates/Dockerfile) or anywhere a JDK is on PATH.
#   OUT (default /out)  output folder; KEYSTORE_PASSWORD  required.
# Layout: out/<component>/*.p12. CA private keys live only in out/_ca and are never mounted into
# runtime containers. Reruns preserve keys unless a server certificate needs new DNS names.
set -euo pipefail
OUT=${OUT:-/out}
PW=${KEYSTORE_PASSWORD:?KEYSTORE_PASSWORD is required}
O="O=uagp"
mkdir -p "$OUT"/{_ca,public,gateway,auth,idp,tomcat,tests}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT

kt() { keytool -noprompt -storepass "$PW" "$@" >/dev/null 2>&1 || { echo "keytool failed: $*" >&2; keytool -noprompt -storepass "$PW" "$@" >&2 || true; exit 1; }; }

# ca <name> <dn>
mkca() {
  local name=$1 dn=$2
  [ -f "$OUT/_ca/$name.p12" ] && return 0
  kt -genkeypair -alias ca -keyalg RSA -keysize 2048 -dname "$dn" -validity 3650 \
     -ext bc:c -ext ku:c=keyCertSign,cRLSign -keystore "$OUT/_ca/$name.p12" -storetype PKCS12 -keypass "$PW"
  keytool -exportcert -rfc -alias ca -keystore "$OUT/_ca/$name.p12" -storepass "$PW" -file "$OUT/public/$name.pem" 2>/dev/null
}

# leaf <ca> <alias> <dn> <san-or-empty> <eku> <outfile> [validity] [startdate]
leaf() {
  local ca=$1 alias=$2 dn=$3 san=$4 eku=$5 outfile=$6 validity=${7:-825} start=${8:-}
  if [ -f "$outfile" ]; then
    [ "$eku" = serverAuth ] || return 0
    local listing dns missing=false
    listing=$(LC_ALL=C keytool -list -v -alias "$alias" -keystore "$outfile" -storepass "$PW")
    local names=()
    IFS=, read -r -a names <<< "$san"
    for dns in "${names[@]}"; do
      if ! grep -Fxq "  DNSName: ${dns#dns:}" <<< "$listing"; then missing=true; break; fi
    done
    [ "$missing" = true ] || return 0
  fi
  local tmp="$T/$alias.p12"
  rm -f "$tmp"
  kt -genkeypair -alias "$alias" -keyalg RSA -keysize 2048 -dname "$dn" -validity "$validity" -keystore "$tmp" -storetype PKCS12 -keypass "$PW"
  kt -certreq -alias "$alias" -keystore "$tmp" -file "$T/$alias.csr"
  local ext=(-ext "bc=ca:false" -ext "ku=digitalSignature,keyEncipherment" -ext "eku=$eku")
  [ -n "$san" ] && ext+=(-ext "san=$san")
  local args=(-gencert -alias ca -keystore "$OUT/_ca/$ca.p12" -infile "$T/$alias.csr" -outfile "$T/$alias.pem" -rfc -validity "$validity")
  [ -n "$start" ] && args+=(-startdate "$start")
  kt "${args[@]}" "${ext[@]}"
  kt -importcert -alias ca -file "$OUT/public/$ca.pem" -keystore "$tmp"
  kt -importcert -alias "$alias" -file "$T/$alias.pem" -keystore "$tmp"
  local staged
  mkdir -p "$(dirname "$outfile")"
  staged=$(mktemp "$outfile.XXXXXXXX")
  cp "$tmp" "$staged"
  chmod a+r "$staged"
  mv -f "$staged" "$outfile"
}

# truststore <outfile> <ca-name>...
truststore() {
  local outfile=$1; shift
  [ -f "$outfile" ] && return 0
  local tmp="$T/ts-$(basename "$outfile")"; rm -f "$tmp"
  for ca in "$@"; do kt -importcert -alias "$ca" -file "$OUT/public/$ca.pem" -keystore "$tmp" -storetype PKCS12; done
  cp "$tmp" "$outfile"
}

mkca server-ca  "CN=UAGP Development Server CA, $O"
mkca workload-ca "CN=UAGP Development Workload CA, $O"
mkca rogue-ca   "CN=UAGP Untrusted CA, $O"

SRV=serverAuth; CLI=clientAuth
# --- server certificates (server CA): hostnames from docs/architecture/overview.md
leaf server-ca gateway     "CN=gateway.uagp.test, $O"  "dns:app-a.uagp.test,dns:app-b.uagp.test,dns:bff.uagp.test,dns:auth.uagp.test,dns:idp.uagp.test" $SRV "$OUT/gateway/server.p12"
leaf server-ca auth-public "CN=auth.uagp.test, $O"     "dns:auth.uagp.test,dns:auth.uagp.internal"     $SRV "$OUT/auth/public.p12"
leaf server-ca auth-private "CN=auth.uagp.internal, $O" "dns:auth.uagp.internal" $SRV "$OUT/auth/private.p12"
leaf server-ca idp         "CN=idp.uagp.test, $O"      "dns:idp.uagp.test,dns:idp.uagp.internal"      $SRV "$OUT/idp/server.p12"
leaf server-ca tomcat      "CN=tomcat.uagp.internal, $O" "dns:tomcat.uagp.internal" $SRV "$OUT/tomcat/server.p12"

# --- workload certificates (workload CA): subject DN CN=<id>,OU=workload,O=uagp
wl() { echo "CN=$1, OU=workload, $O"; }
leaf workload-ca api-gateway   "$(wl api-gateway)" "dns:api-gateway.workload" $CLI "$OUT/gateway/client.p12"
leaf workload-ca api-gateway-2 "$(wl api-gateway)" "dns:api-gateway.workload" $CLI "$OUT/tests/api-gateway-2.p12"   # same DN, different key pair
leaf workload-ca service-a     "$(wl service-a)"   "dns:service-a.workload"   $CLI "$OUT/tomcat/client-service-a.p12"
leaf workload-ca service-b     "$(wl service-b)"   "dns:service-b.workload"   $CLI "$OUT/tests/service-b.p12"
leaf workload-ca intruder      "$(wl intruder)"    "dns:intruder.workload"    $CLI "$OUT/tests/intruder.p12"   # trusted CA, unregistered identity
leaf workload-ca expired       "$(wl api-gateway)" "dns:api-gateway.workload" $CLI "$OUT/tests/expired.p12" 30 "-800d"
leaf rogue-ca    rogue         "CN=api-gateway, OU=workload, $O" "dns:api-gateway.workload" $CLI "$OUT/tests/rogue.p12"   # untrusted CA, spoofed DN

# --- shared development copies for the test runners (S-07: runners hold dev workload keys)
[ -f "$OUT/tests/api-gateway.p12" ] || cp "$OUT/gateway/client.p12" "$OUT/tests/api-gateway.p12"
[ -f "$OUT/tests/service-a.p12" ]   || cp "$OUT/tomcat/client-service-a.p12" "$OUT/tests/service-a.p12"

# --- trust stores: each component trusts only the CA it needs
truststore "$OUT/gateway/truststore-server-ca.p12"   server-ca     # Gateway verifies Authorization Server and Tomcat server certs
truststore "$OUT/auth/truststore-server-ca.p12"      server-ca     # AS verifies Keycloak
truststore "$OUT/auth/truststore-workload-ca.p12"    workload-ca   # private listener: workload client certificates only
truststore "$OUT/tomcat/truststore-workload-ca.p12"  workload-ca   # connector: workload client certificates only
truststore "$OUT/tomcat/truststore-server-ca.p12"    server-ca     # WAR outbound key retrieval (separate from connector trust)
truststore "$OUT/tests/truststore-server-ca.p12"     server-ca
truststore "$OUT/idp/truststore-server-ca.p12"       server-ca

chmod -R a+rX "$OUT" 2>/dev/null || true
chmod -R go-rwx "$OUT/_ca" 2>/dev/null || true
echo "certificates ready in $OUT"
