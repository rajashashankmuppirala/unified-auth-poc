#!/usr/bin/env bash
# Builds jars and WARs in a Java 21 container, then the images (T019). No host Java or Node is needed.
#   scripts/build.sh            build, run unit and component tests, build images
#   SKIP_IMAGES=1 scripts/build.sh   Maven only
set -euo pipefail
cd "$(dirname "$0")/.."
docker volume inspect uagp-m2 >/dev/null 2>&1 || docker volume create uagp-m2 >/dev/null
docker run --rm -v "$PWD":/w -v uagp-m2:/root/.m2 -w /w eclipse-temurin:21-jdk ./mvnw -B -ntp verify "$@"
if [ "${SKIP_IMAGES:-0}" != "1" ]; then
  [ -f .env ] || ./scripts/setup.sh
  docker compose build authorization-server api-gateway tomcat
fi
ls -1 authorization-server/target/authorization-server-*.jar api-gateway/target/api-gateway-*.jar sample-service-a/target/service-a.war sample-service-b/target/service-b.war
