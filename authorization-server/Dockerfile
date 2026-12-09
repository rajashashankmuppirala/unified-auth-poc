# Built from the repository root: docker compose build authorization-server
# The jar is produced by scripts/build.sh in a Java 21 container; no host Java is needed.
FROM eclipse-temurin:21-jre
RUN groupadd --system --gid 10002 uagp && useradd --system --uid 10002 --gid uagp --home /app uagp \
 && mkdir -p /app /data /keys && chown -R uagp:uagp /app /data /keys
WORKDIR /app
COPY --chown=uagp:uagp authorization-server/target/authorization-server-*.jar /app/app.jar
USER uagp
EXPOSE 9000
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=60", "-jar", "/app/app.jar"]
