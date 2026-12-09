#!/usr/bin/env bash
# Test entry point.  scripts/test.sh [--suite public|private|cross|browser|unit|ui|security] [--phase N]
set -euo pipefail
cd "$(dirname "$0")/.."
suite=all; phase=
while [ $# -gt 0 ]; do case "$1" in --suite) suite=$2; shift 2 ;; --phase) phase=$2; shift 2 ;; *) echo "unknown: $1" >&2; exit 2 ;; esac; done
[ -f .env ] || ./scripts/setup.sh
# One pass of every integration, browser and script suite against the running stack (in whichever binding mode it was started).
gate_pass() {
  local rc=0
  for s in public private cross; do docker compose --profile tests run --rm "tests-$s" || rc=1; done
  TEST_GROUPS=browser docker compose --profile tests run --rm -e TEST_GROUPS tests-cross || rc=1
  ./scripts/check-boundary.sh || rc=1
  ./scripts/test-correlation.sh || rc=1
  ./scripts/test-service-errors.sh || rc=1      # stops, pauses and restores the Authorization Server (service-to-service failure mapping)
  ./scripts/test-cache-failures.sh || rc=1      # only does anything when UAGP_CACHE=true: a warm cache must not be served when the source cannot be confirmed
  ./scripts/test-outage.sh || rc=1              # likewise, and restarts the Gateway; last because it restarts services
  ./scripts/scan-logs.sh || rc=1                # no credential shape and no secret value in any container log produced by everything above
  return $rc
}
case "$phase" in
  "") ;;
  1|2|3|4|5|6|7|8|9) # Phase gate (9 = the same gate as 8: Phase 9 adds checks, not modes) (cumulative: every earlier suite runs again): unit + component, then every integration suite against the running stack
     if [ "$phase" -ge 4 ]; then
       ./scripts/test-ui.sh          # the real front-end build and its unit tests
       ./scripts/build.sh            # images are rebuilt: the Gateway image carries both applications
     else
       SKIP_IMAGES=1 ./scripts/build.sh
     fi
     [ -f infrastructure/certificates/out/gateway/server.p12 ] || ./scripts/certs.sh >/dev/null      # the gate must not depend on an earlier start (found when the Phase 10 gate ran on a freshly reset tree)
     ./scripts/test-modes.sh >/dev/null || { echo "mode switch wiring check FAILED"; exit 1; }
     rc=0
     modes_off() { export UAGP_BINDING=false UAGP_BFF=false UAGP_CACHE=false; }
     pass() { # title, then the switches to turn on
       local title=$1; shift
       modes_off; for sw in "$@"; do export "$sw=true"; done
       echo "######## pass: $title"
       docker compose up -d --wait
       gate_pass || rc=1
     }
     pass "defaults (binding off, BFF off, cache off)"
     [ "$phase" -ge 6 ] && pass "certificate binding ON (RFC 8705)" UAGP_BINDING
     [ "$phase" -ge 7 ] && pass "BFF mode ON (server-side sessions on the bff host)" UAGP_BFF
     [ "$phase" -ge 8 ] && pass "token cache ON" UAGP_CACHE
     modes_off; docker compose up -d --wait          # leave the stack in the default modes
     exit $rc ;;
  *) echo "phase $phase has no suite yet" >&2; exit 2 ;;
esac
run() { docker compose --profile tests run --rm ${TEST_GROUPS:+-e TEST_GROUPS} "$1" "${@:2}"; }
case "$suite" in
  unit) SKIP_IMAGES=1 ./scripts/build.sh ;;
  ui) ./scripts/test-ui.sh ;;
  security) # fast security acceptance: static rules and scanners, then the security-focused integration classes against the running stack
     rc=0
     ./scripts/scan-secrets.sh || rc=1
     ./scripts/check-docs.sh || rc=1
     ./scripts/scan-logs.sh --self-test || rc=1
     docker run --rm -v "$PWD":/w -v uagp-m2:/root/.m2 -w /w eclipse-temurin:21-jdk ./mvnw -B -ntp -q -pl internal-security-starter test -Dtest='TestAuthenticationRulesTest,StarterDependencyRulesTest,InternalTokenValidationTest,RedactingMessageConverterTest,ServiceDefinedDecoderTest' || rc=1
     classes='ResourceServerRejectionIT,UpstreamTokenRejectionIT,HeaderSanitizationIT,GatewayErrorsIT,MutualTlsIT,NetworkBoundaryIT,PkceFlowIT,ExternalTokenProfileIT,ExchangePolicyIT,ServiceCrossAudienceIT,RevokedTokenIT,CredentialLeakScanIT,CacheRevocationIT'
     for r in public private cross; do docker compose --profile tests run --rm "tests-$r" -Dit.test="$classes" -Dit.failIfNoSpecifiedTests=false || rc=1; done
     ./scripts/check-boundary.sh || rc=1
     exit $rc ;;
  public) run tests-public ;;
  private) run tests-private ;;
  cross) run tests-cross ;;
  browser) TEST_GROUPS=browser; export TEST_GROUPS; run tests-cross ;;
  all) SKIP_IMAGES=1 ./scripts/build.sh; docker compose up -d --wait; run tests-public; run tests-private; run tests-cross ;;
  *) echo "unknown suite: $suite" >&2; exit 2 ;;
esac
