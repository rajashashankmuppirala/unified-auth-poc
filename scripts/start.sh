#!/usr/bin/env bash
# Starts the isolated Gateway HTTPS demo.
set -euo pipefail
cd "$(dirname "$0")/.."
./scripts/setup.sh
docker compose up --build -d --wait
printf '\nApplication A: https://app-a.uagp.localhost:9444\nApplication B: https://app-b.uagp.localhost:9444\n'
if [ "${UAGP_BFF:-false}" = true ]; then
  printf 'BFF: https://bff.uagp.localhost:9444\n'
fi
printf 'Authorization Server: https://auth.uagp.localhost:9444\nKeycloak: https://idp.uagp.localhost:9444\n'
