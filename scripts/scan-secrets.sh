#!/usr/bin/env bash
# Rejects committed or committable private keys, keystores, and credential patterns (T014, SEC-007, AC-059).
# Scans files that git tracks or would add (tracked + untracked, not ignored). Ignored paths are excluded.
set -uo pipefail
cd "$(dirname "$0")/.."
git rev-parse --git-dir >/dev/null 2>&1 || { echo "not a git repository"; exit 2; }
fail=0
report() { echo "SECRET-SCAN: $1"; fail=1; }
files=$(git ls-files -c -o --exclude-standard -z | tr '\0' '\n' | grep -v -E '^(scripts/scan-secrets\.sh|specs/.*/(spec|tasks|plan|research)\.md|docs/.*\.md)$' || true)
# Documentation may name patterns; only code, config, scripts, and fixtures are content-scanned for literals.
while IFS= read -r f; do
  [ -f "$f" ] || continue
  case "$f" in
    *.p12|*.pfx|*.jks|*.keystore|*.key|*.jwk) report "keystore or key file: $f"; continue ;;
    .env|*/.env|.env.*) [ "$f" = ".env.example" ] || report "environment file: $f" ;;
  esac
  case "$f" in *.png|*.jpg|*.ico|*.woff*|*.jar|*.war|*.zip|package-lock.json) continue ;; esac
  if grep -Iq . "$f" 2>/dev/null; then
    grep -nE -- '-----BEGIN ([A-Z]+ )?PRIVATE KEY-----' "$f" >/dev/null && report "private key block: $f"
    grep -nE -- 'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}' "$f" >/dev/null && report "JWT-shaped value: $f"
    grep -nE -- 'pat_[0-9a-f]{16}_[A-Za-z0-9_-]{43}' "$f" >/dev/null && report "PAT-shaped value: $f"
    grep -nE -- 'AKIA[0-9A-Z]{16}' "$f" >/dev/null && report "cloud key id: $f"
    case "$f" in
      *.yaml|*.yml|*.properties|*.json|*.xml|*.sh)
        # An UPPER_SNAKE_CASE value is an environment variable NAME, not a secret; that exemption is deliberately case-sensitive.
        # literal secret assignments (placeholders like ${VAR}, <x>, @@VAR@@, or empty are allowed)
        grep -nEi -- '(password|secret|api[-_]?key|token)[A-Za-z_.-]*[[:space:]]*[:=][[:space:]]*["'"'"']?[A-Za-z0-9/+_-]{8,}' "$f" \
          | grep -viE '\$\{|\$[A-Z_]+|<[^>]+>|@@|\.\.\.|changeit|example|placeholder|test-only|=\$|getenv|from \.env|:-|"[A-Za-z]+":[[:space:]]*\{|type:|name:|required|description|jwt-secret-key' \
          | grep -vE '[:=][[:space:]]*["'"'"']?[A-Z][A-Z0-9]*(_[A-Z0-9]+)+["'"'"']?[[:space:]]*$' >/dev/null \
          && report "literal credential assignment: $f" ;;
    esac
  fi
done <<< "$files"
[ "$fail" -eq 0 ] && echo "scan-secrets: clean ($(echo "$files" | grep -c .) files scanned)"
exit "$fail"
