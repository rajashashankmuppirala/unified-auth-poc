#!/usr/bin/env bash
# Generates (or lists) the development certificates in a container: no host OpenSSL or Java needed. Certificates are created by the one-shot "certs" service and are
# updated in place if the required server hostnames change.
#   scripts/certs.sh            generate if missing, then list identities and expiry
#   scripts/certs.sh --renew    delete the generated certificates first (and the realm file), then generate fresh ones
set -euo pipefail
cd "$(dirname "$0")/.."
./scripts/setup.sh >/dev/null
if [ "${1:-}" = "--renew" ]; then rm -rf infrastructure/certificates/out infrastructure/identity-provider/out; echo "old certificates removed: restart the stack to use the new ones"; fi
docker compose run --rm certs >/dev/null
./scripts/demo.sh certs
