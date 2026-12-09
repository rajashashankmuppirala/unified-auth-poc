#!/usr/bin/env bash
set -euo pipefail
case "${1:-generate}" in
  generate) exec bash /scripts/generate.sh ;;
  verify)   exec bash /scripts/verify.sh ;;
  list)     exec bash /scripts/list.sh ;;
  *) echo "usage: generate|verify|list" >&2; exit 2 ;;
esac
