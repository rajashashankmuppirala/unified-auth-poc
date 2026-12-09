#!/usr/bin/env bash
# Front-end build and unit tests, exactly as the Gateway image builds them (Node 24 in a container; no host Node is needed).
#   scripts/test-ui.sh
set -euo pipefail
cd "$(dirname "$0")/.."
docker volume inspect uagp-ui-node-modules >/dev/null 2>&1 || docker volume create uagp-ui-node-modules >/dev/null
set -a; [ -f .env ] && . ./.env; set +a
docker run --rm -e BFF_CLIENT_SECRET -e AUTOMATION_CLIENT_SECRET -e KEYCLOAK_AS_CLIENT_SECRET -v "$PWD/sample-ui":/ui -v uagp-ui-node-modules:/ui/node_modules -w /ui node:24.23.0-alpine \
  sh -c 'npm ci --no-audit --no-fund >/dev/null 2>&1 && npm run build 2>&1 | grep -E "Output location|rror" ; npm test 2>&1 | sed "s/\x1b\[[0-9;]*m//g" | grep -E "Test Files|Tests |FAIL|rror" ; test -d dist/app-a/browser && test -d dist/app-b/browser && test -d dist/app-a-bff/browser
    # bundle scan (T162): no secret value anywhere in a bundle; the BFF bundle has no OAuth client id and never starts the OAuth library
    for v in "$BFF_CLIENT_SECRET" "$AUTOMATION_CLIENT_SECRET" "$KEYCLOAK_AS_CLIENT_SECRET"; do
      [ -z "$v" ] || { ! grep -rqF -- "$v" dist && true; } || { echo "BUNDLE SCAN FAILED: a secret value is present in a bundle"; exit 1; }
    done
    if grep -rqF "spa-app-a" dist/app-a-bff; then echo "BUNDLE SCAN FAILED: the BFF bundle contains the SPA client id"; exit 1; fi
    if grep -rqF "provideOAuthClient" dist/app-a-bff || grep -rqiE "client_secret\\s*[:=]\\s*[\"'"'"'][^\"'"'"']" dist/app-a-bff; then echo "BUNDLE SCAN FAILED: OAuth client configuration in the BFF bundle"; exit 1; fi
    echo "bundle scan ok: no secret value in any bundle; the BFF bundle has no OAuth client configuration"'
