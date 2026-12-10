#!/usr/bin/env bash
# Starts the isolated HTTP-only local demo.
set -euo pipefail
cd "$(dirname "$0")/.."
./scripts/setup.sh
docker compose up --build -d --wait
printf '\nApplication A: http://app-a.uagp.localhost:8080\nApplication B: http://app-b.uagp.localhost:8080\n'
if [ "${UAGP_BFF:-false}" = true ]; then
  printf 'BFF: http://bff.uagp.localhost:8080\n'
fi
printf 'Authorization Server (via Gateway): http://auth.uagp.localhost:8080\nKeycloak (via Gateway): http://idp.uagp.localhost:8080\n'
