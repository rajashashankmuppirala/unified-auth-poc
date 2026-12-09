#!/usr/bin/env bash
# scripts/demo.sh latency (T172, FR-048, SC-009): the same 200 requests with the token cache OFF and then ON, against the real running stack. Reports median, p95, mean and maximum
# of curl's total time, how many real token exchanges happened (the Gateway's own counter) and how many cache hits and misses. It asserts NO improvement: it prints what it measured.
# The Gateway is restarted for each setting (UAGP_CACHE) and the stack is left with the cache off. Output also goes to docs/performance-notes.md (section "Latest measurement").
source "$(dirname "$0")/demo-lib.sh"
N=${LATENCY_REQUESTS:-200}; WARM=${LATENCY_WARMUP:-20}
OPS="ops:$MANAGEMENT_PASSWORD"
metric() { # name  tag  value -> COUNT
  gw_curl -u "$OPS" "$GW/actuator/metrics/$1?tag=$2:$3" 2>/dev/null | python3 -c 'import sys,json
try:
    d=json.load(sys.stdin); print(int(next(m["value"] for m in d["measurements"] if m["statistic"]=="COUNT")))
except Exception:
    print(0)'
}
wait_up() { for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' uagp-api-gateway-1 2>/dev/null)" = healthy ] && return 0; sleep 2; done; return 1; }
run_setting() { # on|off
  local flag=false; [ "$1" = on ] && flag=true
  UAGP_CACHE=$flag docker compose up -d --wait api-gateway >/dev/null 2>&1; wait_up || { echo "gateway not healthy"; exit 1; }
  local tok; tok=$(user_token alice "$USER_ALICE_PASSWORD" "openid project:read report:read")
  for _ in $(seq 1 "$WARM"); do gw_curl -o /dev/null -H "Authorization: Bearer $tok" "$GW/api/projects"; done
  local ex0 hit0 miss0; ex0=$(metric uagp.gateway.exchange outcome issued); hit0=$(metric uagp.gateway.token.cache result hit); miss0=$(metric uagp.gateway.token.cache result miss)
  local times; times=$(mktemp)
  for _ in $(seq 1 "$N"); do gw_curl -o /dev/null -w '%{time_total}\n' -H "Authorization: Bearer $tok" "$GW/api/projects" >> "$times"; done
  local ex1 hit1 miss1; ex1=$(metric uagp.gateway.exchange outcome issued); hit1=$(metric uagp.gateway.token.cache result hit); miss1=$(metric uagp.gateway.token.cache result miss)
  python3 - "$times" "$1" $((ex1-ex0)) $((hit1-hit0)) $((miss1-miss0)) <<'PY'
import sys,statistics
t=sorted(float(x)*1000 for x in open(sys.argv[1]).read().split()); n=len(t)
p95=t[min(n-1,int(round(0.95*n))-1)]
print(f"{sys.argv[2]:<4} n={n:<4} median={statistics.median(t):7.1f} ms  p95={p95:7.1f} ms  mean={statistics.mean(t):7.1f} ms  max={t[-1]:7.1f} ms  exchanges={sys.argv[3]:<4} cache_hits={sys.argv[4]:<4} cache_misses={sys.argv[5]}")
PY
  rm -f "$times"
}
say "Measuring $N requests per setting after $WARM warm-up requests (warm-up excluded). Credential: one access token; route GET /api/projects; one request at a time."
OUT=$(mktemp)
{ run_setting off; run_setting on; } | tee "$OUT"
UAGP_CACHE=false docker compose up -d --wait api-gateway >/dev/null 2>&1
{
  echo
  echo "### Latest measurement ($(date -u +%Y-%m-%dT%H:%MZ))"
  echo
  echo "Host: $(uname -sm), Docker $(docker version -f '{{.Server.Version}}' 2>/dev/null); everything on one machine over loopback; $N requests per setting after $WARM warm-up requests; sequential; one access token; route \`GET /api/projects\`."
  echo
  echo '```'; cat "$OUT"; echo '```'
} > /tmp/uagp-latency-section.md
python3 - <<'PY'
import re
p="docs/performance-notes.md"
try: s=open(p).read()
except FileNotFoundError: s="# Performance notes\n"
sec=open("/tmp/uagp-latency-section.md").read()
s=re.sub(r"\n### Latest measurement.*\Z","",s,flags=re.S)
open(p,"w").write(s.rstrip()+"\n"+sec)
PY
say "Written to docs/performance-notes.md. The stack was left with the cache OFF."
