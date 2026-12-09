#!/usr/bin/env bash
# Verifies the generated certificates (T016). SELF_TEST=1 also proves the verifier can fail by
# mutating a copy so that a workload certificate chains to the server CA.
set -euo pipefail
OUT=${OUT:-/out}; PW=${KEYSTORE_PASSWORD:?KEYSTORE_PASSWORD is required}
HERE=$(cd "$(dirname "$0")" && pwd)
java "$HERE/Verify.java" "$OUT" "$PW"
if [ "${SELF_TEST:-0}" = "1" ]; then
  echo; echo "== self-test: mutated copy must FAIL"
  M=$(mktemp -d); trap 'rm -rf "$M"' EXIT
  cp -R "$OUT"/. "$M"/
  rm -f "$M/tomcat/client-service-a.p12"
  keytool -noprompt -storepass "$PW" -genkeypair -alias service-a -keyalg RSA -keysize 2048 -dname "CN=service-a, OU=workload, O=uagp" -keystore "$M/tomcat/client-service-a.p12" -storetype PKCS12 -keypass "$PW" >/dev/null 2>&1
  keytool -noprompt -storepass "$PW" -certreq -alias service-a -keystore "$M/tomcat/client-service-a.p12" -file "$M/x.csr" >/dev/null 2>&1
  keytool -noprompt -storepass "$PW" -gencert -alias ca -keystore "$M/_ca/server-ca.p12" -infile "$M/x.csr" -outfile "$M/x.pem" -rfc -validity 400 -ext eku=clientAuth >/dev/null 2>&1
  keytool -noprompt -storepass "$PW" -importcert -alias ca -file "$M/public/server-ca.pem" -keystore "$M/tomcat/client-service-a.p12" >/dev/null 2>&1
  keytool -noprompt -storepass "$PW" -importcert -alias service-a -file "$M/x.pem" -keystore "$M/tomcat/client-service-a.p12" >/dev/null 2>&1
  if java "$HERE/Verify.java" "$M" "$PW" >"$M/mut.log" 2>&1; then echo "SELF-TEST FAILED: mutated certificates were accepted"; exit 1; fi
  grep -E "FAIL" "$M/mut.log" | head -3
  echo "self-test OK: the verifier rejects a workload certificate signed by the server CA"
fi
