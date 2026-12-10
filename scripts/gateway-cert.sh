#!/usr/bin/env bash
# Generate only the loopback Gateway's development certificate.
set -euo pipefail
cd "$(dirname "$0")/.."
tls_dir=infrastructure/gateway-tls/out
if [ -s "$tls_dir/gateway.crt" ] && [ -s "$tls_dir/gateway.key" ]; then
    exit 0
fi
mkdir -p "$tls_dir"
chmod 700 "$tls_dir"
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -subj '/CN=app-a.uagp.localhost' \
    -addext 'subjectAltName=DNS:app-a.uagp.localhost,DNS:app-b.uagp.localhost,DNS:bff.uagp.localhost,DNS:auth.uagp.localhost,DNS:idp.uagp.localhost' \
    -addext 'extendedKeyUsage=serverAuth' \
    -keyout "$tls_dir/gateway.key" -out "$tls_dir/gateway.crt" 2>/dev/null
# The unprivileged container process reads the mounted files; the host directory is owner-only.
chmod 644 "$tls_dir/gateway.crt" "$tls_dir/gateway.key"
