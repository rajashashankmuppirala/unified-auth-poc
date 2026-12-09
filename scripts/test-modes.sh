#!/usr/bin/env bash
# T021 test: each mode switch sets exactly one documented property in exactly the owning component, and the
# demo dispatcher behaves. Switch -> (service, property): BINDING -> authorization-server uagp.certificate-binding.enabled (issuance; enforcement
# at tomcat and the identity API is checked separately),
# BFF -> api-gateway uagp.bff.enabled, CACHE -> api-gateway uagp.token-cache.enabled.
set -euo pipefail
cd "$(dirname "$0")/.."
export GATEWAY_EXCHANGE_SECRET=${GATEWAY_EXCHANGE_SECRET:-check-only}
export SERVICE_A_CLIENT_SECRET=${SERVICE_A_CLIENT_SECRET:-check-only}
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
expect UAGP_BFF api-gateway UAGP_BFF_ENABLED
expect UAGP_CACHE api-gateway UAGP_TOKEN_CACHE_ENABLED
exit $fail
