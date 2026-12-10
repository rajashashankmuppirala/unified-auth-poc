#!/usr/bin/env bash
# Generates .env from .env.example. Existing non-empty values are never overwritten (T013).
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || cp .env.example .env
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "${1:-24}"; echo; }
tmp=$(mktemp)
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    ''|\#*) printf '%s\n' "$line" ;;
    *=*) key=${line%%=*}; val=${line#*=}
         if [ -z "$val" ]; then
           existing=$(grep -E "^${key}=" .env | head -1 | cut -d= -f2- || true)
           if [ -n "${existing:-}" ]; then printf '%s=%s\n' "$key" "$existing"; else printf '%s=%s\n' "$key" "$(rand $([ "$key" = PAT_HASH_KEY ] && echo 64 || echo 24))"; fi   # the PAT hash key needs at least 32 characters
         else
           existing=$(grep -E "^${key}=" .env | head -1 | cut -d= -f2- || true)
           printf '%s=%s\n' "$key" "${existing:-$val}"
         fi ;;
  esac
done < .env.example > "$tmp"
# keep any extra keys the user added to .env
while IFS= read -r line; do
  case "$line" in ''|\#*) continue ;; esac
  key=${line%%=*}
  grep -q "^${key}=" "$tmp" || printf '%s\n' "$line" >> "$tmp"
done < .env
mv "$tmp" .env; chmod 600 .env
echo ".env ready ($(grep -cE '^[A-Z_]+=' .env) keys)"
# The Keycloak realm file is rendered from the template with the generated secrets. It must be a FILE before Compose starts: if it is missing, Docker creates a directory at the
# mount path and Keycloak fails to start (found by the clean-checkout verification, Phase 9).
[ -d infrastructure/identity-provider/out/uagp-edge-realm.json ] && rm -rf infrastructure/identity-provider/out/uagp-edge-realm.json
./scripts/render-realm.sh
./scripts/gateway-cert.sh
