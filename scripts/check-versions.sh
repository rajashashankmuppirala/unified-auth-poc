#!/usr/bin/env bash
# Rejects snapshot, milestone, RC, alpha, and beta dependency versions (T004, Plan: no pre-release dependencies).
# Usage: scripts/check-versions.sh [dependency-list-file]   (default: resolves the real reactor with dependency:list)
set -euo pipefail
cd "$(dirname "$0")/.."
list=${1:-}
if [ -z "$list" ]; then
  list=$(mktemp)
  ./mvnw -B -q dependency:list -DincludeScope=test -DoutputFile="$list" -DappendOutput=true >/dev/null
fi
bad=$(grep -Ei ':[^:]*([-.](M|RC)[0-9]+|-alpha|-beta|SNAPSHOT)[^:]*:(compile|runtime|test|provided)' "$list" | sort -u || true)
if [ -n "$bad" ]; then echo "Pre-release dependencies found:"; echo "$bad"; exit 1; fi
echo "No snapshot, milestone, RC, alpha, or beta dependencies ($(grep -cE ':(compile|runtime|test|provided)' "$list") resolved)."
