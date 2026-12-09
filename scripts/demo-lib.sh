#!/usr/bin/env bash
# Shared helpers for the demonstration scripts. Secrets come from .env and are never printed; tokens are shown shortened.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || ./scripts/setup.sh
set -a; . ./.env; set +a
CA=infrastructure/certificates/out/public/server-ca.pem
AS_PORT=${AS_HOST_PORT:-9000}
GW_PORT=8443
AS="https://auth.uagp.test:$AS_PORT"
GW="https://app-a.uagp.test:$GW_PORT"
# name mapping for the host, with certificate and hostname verification ON (only the server CA is trusted)
as_curl() { curl -sS --cacert "$CA" --resolve "auth.uagp.test:$AS_PORT:127.0.0.1" "$@"; }
gw_curl() { curl -sS --cacert "$CA" --resolve "app-a.uagp.test:$GW_PORT:127.0.0.1" "$@"; }
short() { printf '%s...' "${1:0:24}"; }
json_field() { python3 -c "import sys,json; print(json.load(sys.stdin).get('$1',''))"; }
say() { printf '\n== %s\n' "$*"; }

machine_token() {
  as_curl -u "external-automation-client:$AUTOMATION_CLIENT_SECRET" -d grant_type=client_credentials -d scope=report:read "$AS/oauth2/token" | json_field access_token
}

# Authorization Code with PKCE for a local user, driven with curl (login form, CSRF token, redirect).
user_token() { user_token_json "$@" | json_field access_token; }

# the whole token response (access token, ID token, no refresh token) of the same flow
user_token_json() { # $1 login  $2 password  $3 scope
  local jar; jar=$(mktemp); local verifier challenge loc csrf code
  verifier=$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n' | cut -c1-64)
  challenge=$(printf '%s' "$verifier" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
  local redirect="https://app-a.uagp.test:8443/callback" enc_scope; enc_scope=$(printf '%s' "$3" | sed 's/ /%20/g')
  local authz="$AS/oauth2/authorize?response_type=code&client_id=spa-app-a&redirect_uri=$redirect&scope=$enc_scope&state=s&nonce=n&code_challenge=$challenge&code_challenge_method=S256"
  as_curl -c "$jar" -b "$jar" -o /dev/null "$authz"
  csrf=$(as_curl -c "$jar" -b "$jar" "$AS/login" | sed -n 's/.*name="_csrf"[^>]*value="\([^"]*\)".*/\1/p' | head -1)
  loc=$(as_curl -c "$jar" -b "$jar" -o /dev/null -D - --data-urlencode "username=$1" --data-urlencode "password=$2" --data-urlencode "_csrf=$csrf" "$AS/login" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
  loc=$(as_curl -c "$jar" -b "$jar" -o /dev/null -D - "${loc/https:\/\/auth.uagp.test:9000/$AS}" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
  code=$(printf '%s' "$loc" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
  rm -f "$jar"
  as_curl -d grant_type=authorization_code -d client_id=spa-app-a --data-urlencode "redirect_uri=$redirect" -d "code=$code" -d "code_verifier=$verifier" "$AS/oauth2/token"
}
