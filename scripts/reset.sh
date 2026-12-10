#!/usr/bin/env bash
# Stops everything and deletes generated state: volumes, signing key, rendered realm, .env. With --all also the build output (target/, sample-ui/dist).
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose --profile tests down -v --remove-orphans || true
rm -rf infrastructure/identity-provider/out/uagp-edge-realm.json infrastructure/gateway-tls/out .env
if [ "${1:-}" = "--all" ]; then rm -rf sample-ui/dist sample-ui/.angular; find . -name target -maxdepth 2 -type d -exec rm -rf {} + 2>/dev/null || true; fi
echo "reset complete: development data, signing key and .env are gone. Next: scripts/start.sh"
