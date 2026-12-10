#!/usr/bin/env bash
# Initialize or rotate the local Gateway leaf certificate under a stable development CA.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != --rotate ]; }; then
    echo "Usage: $0 [--rotate]" >&2
    exit 2
fi

tls_dir=infrastructure/gateway-tls/out
serving_dir=$tls_dir/serving
ca_cert=$tls_dir/ca.crt
ca_key=$tls_dir/ca.key
umask 077
mkdir -p "$serving_dir"
chmod 700 "$tls_dir"
# The parent is owner-only on the host. The Gateway mounts only the serving subdirectory.
chmod 755 "$serving_dir"
if ! mkdir "$tls_dir/.rotation-lock" 2>/dev/null; then
    echo "Another Gateway certificate operation holds $tls_dir/.rotation-lock." >&2
    exit 1
fi
work_dir="$tls_dir/.rotation-lock"
trap 'rm -rf "$work_dir"' EXIT

if [ -L "$serving_dir/current" ]; then
    if [ ! -s "$ca_cert" ] || [ ! -s "$ca_key" ] ||
       [ ! -s "$serving_dir/current/gateway.crt" ] || [ ! -s "$serving_dir/current/gateway.key" ]; then
        echo "Gateway certificate state is incomplete. Restore the CA and current certificate files." >&2
        exit 1
    fi
    [ "$#" -ne 0 ] || exit 0
fi

if [ ! -s "$ca_cert" ] || [ ! -s "$ca_key" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 730 \
        -subj '/CN=UAGP Gateway Local Development CA' \
        -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -addext 'subjectKeyIdentifier=hash' \
        -keyout "$work_dir/ca.key" -out "$work_dir/ca.crt" 2>"$work_dir/openssl.log" ||
        { cat "$work_dir/openssl.log" >&2; exit 1; }
    chmod 644 "$work_dir/ca.crt"
    mv "$work_dir/ca.key" "$ca_key"
    mv "$work_dir/ca.crt" "$ca_cert"
fi

cat > "$work_dir/leaf.ext" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:app-a.uagp.localhost,DNS:app-b.uagp.localhost,DNS:bff.uagp.localhost,DNS:auth.uagp.localhost,DNS:idp.uagp.localhost
EXT
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=app-a.uagp.localhost' \
    -keyout "$work_dir/gateway.key" -out "$work_dir/gateway.csr" 2>"$work_dir/openssl.log" ||
    { cat "$work_dir/openssl.log" >&2; exit 1; }
openssl x509 -req -in "$work_dir/gateway.csr" -days 30 -sha256 \
    -CA "$ca_cert" -CAkey "$ca_key" -set_serial "0x$(openssl rand -hex 16)" \
    -extfile "$work_dir/leaf.ext" -out "$work_dir/gateway.crt"
openssl verify -purpose sslserver -CAfile "$ca_cert" "$work_dir/gateway.crt" >/dev/null

version_dir=$(mktemp -d "$serving_dir/leaf.XXXXXXXX")
# Present the issuing CA in the chain for the Chromium test runner's CA pin.
cat "$work_dir/gateway.crt" "$ca_cert" > "$version_dir/gateway.crt"
mv "$work_dir/gateway.key" "$version_dir/gateway.key"
chmod 644 "$version_dir/gateway.crt" "$version_dir/gateway.key"
chmod 755 "$version_dir"

if [ "$#" -eq 1 ]; then
    docker compose run --rm --no-deps -e "GATEWAY_TLS_VERSION=${version_dir##*/}" gateway-tls-publisher
fi

# Keep the host-side snapshot in sync for clients and the next Compose start.
python3 - "$serving_dir" "${version_dir##*/}" <<'PY'
import os
from pathlib import Path
import sys

serving = Path(sys.argv[1])
next_link = serving / (sys.argv[2] + ".next")
next_link.symlink_to(sys.argv[2], target_is_directory=True)
os.replace(next_link, serving / "current")
PY
openssl x509 -in "$serving_dir/current/gateway.crt" -noout -serial -enddate
