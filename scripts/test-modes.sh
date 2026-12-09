#!/usr/bin/env bash
# T021 test: each mode switch sets exactly one documented property in exactly the owning component, and the
# demo dispatcher behaves. Switch -> (service, property): BINDING -> authorization-server uagp.certificate-binding.enabled (issuance; enforcement
# at tomcat and the identity API is checked separately),
# BFF -> api-gateway uagp.bff.enabled, CACHE -> api-gateway uagp.token-cache.enabled.
set -euo pipefail
cd "$(dirname "$0")/.."
export KEYSTORE_PASSWORD=${KEYSTORE_PASSWORD:-check-only}
fail=0
env_of() { # switch value -> json of "service:KEY=VAL" lines for the three UAGP_* properties
  env "$1=$2" docker compose config --format json | python3 -I -c '
import json,sys
c=json.load(sys.stdin)
for n,s in c["services"].items():
    for k,v in (s.get("environment") or {}).items():
        if k.startswith("UAGP_"): print(f"{n}:{k}={v}")'
}
expect() { # switch  service  KEY
  local sw=$1 svc=$2 key=$3
  local on off; on=$(env_of "$sw" true | sort); off=$(env_of "$sw" false | sort)
  echo "$on" | grep -qx "$svc:$key=true" || { echo "FAIL $sw=true does not set $svc:$key"; fail=1; }
  echo "$off" | grep -qx "$svc:$key=false" || { echo "FAIL $sw=false does not set $svc:$key=false"; fail=1; }
  local changed; changed=$(diff <(echo "$off") <(echo "$on") | grep -c '^[<>]' || true)
  [ "$changed" -eq 2 ] || { echo "FAIL $sw changes $((changed/2)) properties, expected exactly 1"; fail=1; }
  echo "ok  $sw -> $svc $key (exactly one property changes)"
}
expect UAGP_BINDING authorization-server UAGP_CERTIFICATE_BINDING_ENABLED
# The same switch also turns ENFORCEMENT on where tokens are presented (not a UAGP_ property): both services and the identity API require a matching cnf.
enforce() { # service
  local on off
  on=$(env UAGP_BINDING=true docker compose config --format json | python3 -I -c 'import json,sys; c=json.load(sys.stdin); print((c["services"]["'$1'"].get("environment") or {}).get("PLATFORM_SECURITY_CERTIFICATEBINDINGREQUIRED"))')
  off=$(env UAGP_BINDING=false docker compose config --format json | python3 -I -c 'import json,sys; c=json.load(sys.stdin); print((c["services"]["'$1'"].get("environment") or {}).get("PLATFORM_SECURITY_CERTIFICATEBINDINGREQUIRED"))')
  [ "$on" = true ] && [ "$off" = false ] && echo "ok  UAGP_BINDING -> $1 certificate-binding-required" || { echo "FAIL UAGP_BINDING does not set enforcement at $1 (on=$on off=$off)"; fail=1; }
}
enforce tomcat
enforce authorization-server
expect UAGP_BFF api-gateway UAGP_BFF_ENABLED
expect UAGP_CACHE api-gateway UAGP_TOKEN_CACHE_ENABLED
echo "-- demo.sh: unknown subcommand must exit non-zero"
if ./scripts/demo.sh bogus >/dev/null 2>&1; then echo "FAIL unknown subcommand exited 0"; fail=1; else echo "ok  unknown subcommand rejected (exit $?)"; fi
echo "-- demo.sh certs"
out=$(./scripts/demo.sh certs); echo "$out" | sed -n '1,6p'; echo "$out" | grep -q 'CN=api-gateway, OU=workload, O=uagp' || { echo 'FAIL gateway identity not listed'; fail=1; }
echo "$out" | grep -q 'expired.p12' || { echo 'FAIL expired cert not listed'; fail=1; }
exit $fail
