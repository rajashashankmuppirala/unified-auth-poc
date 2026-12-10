# Built from the repository root. Stage 1 builds the Angular workspace; stage 2 packages the Gateway jar.
FROM node:24.23.0-alpine AS ui
WORKDIR /ui
COPY sample-ui/package.json sample-ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY sample-ui/ ./
RUN npm run build

FROM eclipse-temurin:21-jre
RUN groupadd --system --gid 10003 uagp && useradd --system --uid 10003 --gid uagp --home /app uagp \
 && mkdir -p /app/static && chown -R uagp:uagp /app
WORKDIR /app
COPY --chown=uagp:uagp api-gateway/target/api-gateway-*.jar /app/app.jar
COPY --from=ui --chown=uagp:uagp /ui/dist /app/static
USER uagp
EXPOSE 9444
# DNS caching is set in GatewayApplication.main (the java.security file overrides system properties). Short keep-alive (2 s): a restarted Authorization Server is found again at once and no request is sent on a dead
# pooled connection (POSTs are never retried, FR-060). Found by the outage test (AC-045).
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=60", "-Djdk.httpclient.keepalive.timeout=2", "-jar", "/app/app.jar"]
