FROM tomcat:11.0.30-jdk21-temurin
# No default applications: no manager, host-manager, examples, docs, or ROOT.
RUN rm -rf /usr/local/tomcat/webapps/* /usr/local/tomcat/webapps.dist \
 && rm -f /usr/local/tomcat/conf/tomcat-users.xml \
 && groupadd --system --gid 10001 tomcat && useradd --system --uid 10001 --gid tomcat --home /usr/local/tomcat tomcat
COPY infrastructure/tomcat/server.xml /usr/local/tomcat/conf/server.xml
COPY infrastructure/tomcat/dns-cache.security /usr/local/tomcat/conf/dns-cache.security
COPY --chmod=0755 infrastructure/tomcat/setenv.sh /usr/local/tomcat/bin/setenv.sh
# Both WARs run in this one JVM, each with its own configuration, audience, H2 file and fixtures (T072).
COPY sample-service-a/target/service-a.war sample-service-b/target/service-b.war /usr/local/tomcat/webapps/
RUN mkdir -p /opt/uagp/config /data && chown -R tomcat:tomcat /usr/local/tomcat /opt/uagp /data
USER tomcat
EXPOSE 8443
CMD ["catalina.sh", "run"]
