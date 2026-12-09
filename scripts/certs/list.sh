#!/usr/bin/env bash
# Lists certificate identities and expiry (used by scripts/demo.sh certs).
set -euo pipefail
OUT=${OUT:-/out}; PW=${KEYSTORE_PASSWORD:?KEYSTORE_PASSWORD is required}
printf '%-34s %-48s %s\n' FILE SUBJECT EXPIRES
for f in $(cd "$OUT" && find . -name '*.p12' -not -path './_ca/*' -not -name 'truststore-*' | sort); do
  for al in $(keytool -list -keystore "$OUT/$f" -storepass "$PW" 2>/dev/null | awk -F, '/PrivateKeyEntry/ {print $1}'); do
    keytool -list -v -alias "$al" -keystore "$OUT/$f" -storepass "$PW" 2>/dev/null | awk -v f="${f#./}" '
      /^Owner:/ && !o { sub(/^Owner: /,""); o=$0 }
      /^Valid from:/ && !v { sub(/.*until: /,""); v=$0; printf "%-34s %-48s %s\n", f, o, v }'
  done
done
