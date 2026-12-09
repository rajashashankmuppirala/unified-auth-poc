#!/bin/sh
# Resolve ${KEYSTORE_PASSWORD} in server.xml from the environment, so no secret appears in arguments.
CATALINA_OPTS="$CATALINA_OPTS -Dorg.apache.tomcat.util.digester.PROPERTY_SOURCE=org.apache.tomcat.util.digester.EnvironmentPropertySource"
# Per-WAR configuration files live under /opt/uagp/config/<service>/ (mounted read-only by compose).
CATALINA_OPTS="$CATALINA_OPTS -XX:MaxRAMPercentage=60 -Djava.security.egd=file:/dev/urandom -Djava.security.properties=/usr/local/tomcat/conf/dns-cache.security"
export CATALINA_OPTS
