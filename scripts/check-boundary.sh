#!/usr/bin/env bash
# Assert that the running Compose project publishes only the Gateway HTTPS listener.
set -euo pipefail
cd "$(dirname "$0")/.."
published=$(docker compose ps --format json | jq -sr '
  map(if type == "array" then .[] else . end)
  | [.[] | .Service as $service | .Publishers[]? | select(.PublishedPort > 0)
    | "\($service):\(.PublishedPort):\(.TargetPort)/\(.Protocol)"] | unique | .[]')
if [ "$published" != "api-gateway:8443:8443/tcp" ]; then
  printf 'Unexpected published ports:\n%s\n' "$published" >&2
  exit 1
fi
printf 'Only the Gateway publishes HTTPS on host port 8443.\n'
