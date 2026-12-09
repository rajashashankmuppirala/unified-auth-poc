#!/usr/bin/env bash
# Demonstration dispatcher (T021, FR-069). Subcommands are added by the phase that introduces them.
set -euo pipefail
cd "$(dirname "$0")/.."
cmd=${1:-}
case "$cmd" in
  certs)
    [ -f .env ] || { echo ".env missing: run scripts/setup.sh" >&2; exit 1; }
    set -a; . ./.env; set +a
    docker build -q -f infrastructure/certificates/Dockerfile -t uagp-certs . >/dev/null
    docker run --rm -e KEYSTORE_PASSWORD -v "$PWD/infrastructure/certificates/out":/out uagp-certs list ;;
  discovery) exec ./scripts/demo-discovery.sh ;;
  machine) exec ./scripts/demo-machine.sh ;;
  pat) exec ./scripts/demo-pat.sh ;;
  mtls) exec ./scripts/demo-mtls.sh ;;
  binding) exec ./scripts/demo-binding.sh ;;
  latency|cache) exec ./scripts/measure-latency.sh ;;
  negative) exec ./scripts/demo-negative.sh ;;
  bff) exec ./scripts/demo-bff.sh ;;
  core) exec ./scripts/demo-core.sh ;;
  token) # prints an access token for a development user (default alice) so the documented curl examples can use it
    source ./scripts/demo-lib.sh; u=${2:-alice}; pw=$(printf '%s' "$u" | tr a-z A-Z); var="USER_${pw}_PASSWORD"
    user_token "$u" "${!var}" "${3:-openid project:read project:write report:read report:generate pat:manage}" ;;
  *) echo "usage: scripts/demo.sh {core|certs|discovery|machine|pat|mtls|negative|binding|bff|latency|cache|token [user]}" >&2; exit 2 ;;
esac
