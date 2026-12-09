#!/usr/bin/env bash
# Assert the demo publishes exactly three loopback ports.
set -euo pipefail
cd "$(dirname "$0")/.."
published=$(docker compose ps --format json | jq -sr '
  map(if type == "array" then .[] else . end)
  | [.[].Publishers[]? | select(.PublishedPort > 0) | "\(.URL):\(.PublishedPort):\(.TargetPort)"] | sort | .[]')
approved=$(printf '%s\n' 127.0.0.1:8080:8080 127.0.0.1:8081:8081 127.0.0.1:9100:9100)
if [ "$published" != "$approved" ]; then
    printf 'Unexpected port bindings:\n%s\n' "$published" >&2
    exit 1
fi
printf 'Loopback bindings verified:\n%s\n' "$published"
