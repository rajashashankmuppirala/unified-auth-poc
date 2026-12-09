#!/usr/bin/env bash
# Demonstration dispatcher (T021, FR-069). Subcommands are added by the phase that introduces them.
set -euo pipefail
cd "$(dirname "$0")/.."
cmd=${1:-}
case "$cmd" in
  direct) exec ./scripts/demo-direct.sh ;;
  discovery) exec ./scripts/demo-discovery.sh ;;
  machine) exec ./scripts/demo-machine.sh ;;
  pat) exec ./scripts/demo-pat.sh ;;
  latency|cache) exec ./scripts/measure-latency.sh ;;
  negative) exec ./scripts/demo-negative.sh ;;
  bff) exec ./scripts/demo-bff.sh ;;
  core) exec ./scripts/demo-core.sh ;;
  token) # prints an access token for a development user (default alice) so the documented curl examples can use it
    source ./scripts/demo-lib.sh; u=${2:-alice}; pw=$(printf '%s' "$u" | tr a-z A-Z); var="USER_${pw}_PASSWORD"
    user_token "$u" "${!var}" "${3:-openid project:read project:write report:read report:generate pat:manage}" ;;
  *) echo "usage: scripts/demo.sh {core|direct|discovery|machine|pat|negative|bff|latency|cache|token [user]}" >&2; exit 2 ;;
esac
