#!/usr/bin/env bash
# Assert the demo publishes only the Gateway loopback port.
set -euo pipefail
cd "$(dirname "$0")/.."
published=$(docker compose ps --format json | jq -sr '
  map(if type == "array" then .[] else . end)
  | [.[] | .Service as $service | .Publishers[]? | select(.PublishedPort > 0) | "\($service):\(.URL):\(.PublishedPort):\(.TargetPort)"] | sort | .[]')
approved=$(printf '%s\n' api-gateway:127.0.0.1:8080:8080)
if [ "$published" != "$approved" ]; then
    printf 'Unexpected port bindings:\n%s\n' "$published" >&2
    exit 1
fi
printf 'Loopback bindings verified:\n%s\n' "$published"
