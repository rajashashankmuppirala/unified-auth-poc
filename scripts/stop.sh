#!/usr/bin/env bash
# Stops the POC and keeps its data (database volumes, certificates, .env). Use scripts/reset.sh to delete everything.
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose --profile tests down --remove-orphans
echo "stopped (data kept)"
