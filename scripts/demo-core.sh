#!/usr/bin/env bash
# scripts/demo.sh core: the core demonstration from the command line, in order. Browser steps are in docs/demo/browser-demonstration.md.
set -uo pipefail
cd "$(dirname "$0")/.."
for step in discovery machine pat mtls negative; do printf '\n############ demo.sh %s ############\n' "$step"; ./scripts/demo.sh "$step" || { echo "STEP FAILED: $step"; exit 1; }; done
printf '\n############ done ############\nBrowser: https://app-a.uagp.test:8443 then https://app-b.uagp.test:8443 (one sign-in serves both).\nOptional: UAGP_BINDING=true scripts/start.sh && scripts/demo.sh binding | UAGP_BFF=true scripts/start.sh && scripts/demo.sh bff | scripts/demo.sh latency\n'
