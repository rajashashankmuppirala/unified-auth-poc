#!/bin/sh
# Per-WAR configuration files live under /opt/uagp/config/<service>/ (mounted read-only by compose).
CATALINA_OPTS="$CATALINA_OPTS -XX:MaxRAMPercentage=60 -Djava.security.egd=file:/dev/urandom -Djava.security.properties=/usr/local/tomcat/conf/dns-cache.security"
export CATALINA_OPTS
