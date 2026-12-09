#!/usr/bin/env bash
# Starts the POC and returns when every service reports healthy (no fixed sleeps: Compose waits on each health check).
#   scripts/start.sh                   default mode: direct SPA, no binding, no cache
#   UAGP_BFF=true scripts/start.sh     also BFF mode on https://bff.uagp.test:8443
#   UAGP_BINDING=true / UAGP_CACHE=true  likewise (certificate-bound tokens / token cache)
# Safe to repeat. Creates .env with generated secrets and the development certificates on first use. Never prints a secret.
set -euo pipefail
cd "$(dirname "$0")/.."
./scripts/setup.sh >/dev/null
hosts='auth.uagp.test app-a.uagp.test app-b.uagp.test bff.uagp.test idp.uagp.test'
missing=""; for h in $hosts; do grep -qE "(^|[[:space:]])$h([[:space:]]|$)" /etc/hosts 2>/dev/null || missing="$missing $h"; done
if [ -n "$missing" ]; then
  echo "Browser use needs these names to resolve to this machine. Run once:"
  echo "  echo '127.0.0.1 $hosts' | sudo tee -a /etc/hosts"
  echo "(missing now:$missing; the command-line demos and the test suites do not need this)"
fi
docker compose up --build -d --wait
echo
echo "Running. Modes: binding=${UAGP_BINDING:-false} bff=${UAGP_BFF:-false} cache=${UAGP_CACHE:-false}"
echo "  Application A  https://app-a.uagp.test:8443   (direct SPA, PKCE)"
echo "  Application B  https://app-b.uagp.test:8443"
[ "${UAGP_BFF:-false}" = true ] && echo "  BFF mode       https://bff.uagp.test:8443"
echo "  Authorization Server  https://auth.uagp.test:9000 (published on host port ${AS_HOST_PORT:-9000})   Keycloak  https://idp.uagp.test:8444"
echo "  Trust the CA in your browser (optional): infrastructure/certificates/out/public/server-ca.pem"
echo "  Development users: alice bob (USER), victor (VIEWER), carol (ADMIN); passwords are in .env (USER_*_PASSWORD)"
