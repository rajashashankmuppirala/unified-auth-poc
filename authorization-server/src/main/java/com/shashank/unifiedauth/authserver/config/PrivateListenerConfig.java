package com.shashank.unifiedauth.authserver.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.apache.catalina.connector.Connector;
import org.apache.coyote.http11.Http11NioProtocol;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * The private mutual-TLS listener (T052, FR-034, ADR-0011, ADR-0015). A second Tomcat connector whose trust store holds only the
 * workload CA, so a certificate from any other CA never reaches application code. {@code tls_client_auth} then matches the exact subject DN.
 */
@Configuration
public class PrivateListenerConfig {

    /** Paths each listener serves. Anything else gets 404 on that listener, whatever the security chains would say. */
    static final List<String> PRIVATE_PATHS = List.of("/oauth2/token", "/oauth2/introspect", "/api/", "/actuator/health");

    @Bean
    @ConditionalOnProperty(prefix = "uagp.listeners", name = "private-enabled", havingValue = "true")
    WebServerFactoryCustomizer<TomcatServletWebServerFactory> privateConnector(ListenerProperties props) {
        return factory -> {
            Connector c = new Connector("org.apache.coyote.http11.Http11NioProtocol");
            c.setPort(props.privatePort());
            c.setScheme("https");
            c.setSecure(true);
            Http11NioProtocol p = (Http11NioProtocol) c.getProtocolHandler();
            // Bind to the address the private name resolves to (the backend network interface), so the edge network cannot reach this port at all (T052).
            if (props.privateBindHost() != null && !props.privateBindHost().isBlank()) {
                try { p.setAddress(java.net.InetAddress.getByName(props.privateBindHost())); }
                catch (java.net.UnknownHostException e) { throw new IllegalStateException("Cannot resolve uagp.listeners.private-bind-host", e); }
            }
            p.setSSLEnabled(true);
            SSLHostConfig h = new SSLHostConfig();
            h.setProtocols("TLSv1.3,TLSv1.2");
            h.setCertificateVerification("required");                                  // a client certificate is mandatory here
            h.setTruststoreFile(props.privateTruststore());                            // workload CA only
            h.setTruststoreType("PKCS12");
            h.setTruststorePassword(props.password());
            SSLHostConfigCertificate cert = new SSLHostConfigCertificate(h, SSLHostConfigCertificate.Type.RSA);
            cert.setCertificateKeystoreFile(props.privateKeystore());
            cert.setCertificateKeystoreType("PKCS12");
            cert.setCertificateKeystorePassword(props.password());
            cert.setCertificateKeyAlias(props.privateKeyAlias());
            h.addCertificate(cert);
            p.addSslHostConfig(h);
            factory.addAdditionalConnectors(c);
        };
    }

    /** Keeps public-only surfaces off the private port and the identity API off the public port. */
    @Bean
    FilterRegistrationBean<OncePerRequestFilter> listenerRouting(ListenerGuard guard) {
        OncePerRequestFilter filter = new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
                String path = req.getRequestURI();
                boolean isPrivate = guard.isPrivate(req);
                boolean allowed = isPrivate ? PRIVATE_PATHS.stream().anyMatch(path::startsWith) : !path.startsWith("/api/");
                if (!allowed) { res.sendError(HttpServletResponse.SC_NOT_FOUND); return; }
                chain.doFilter(req, res);
            }
        };
        FilterRegistrationBean<OncePerRequestFilter> reg = new FilterRegistrationBean<>(filter);
        reg.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
        return reg;
    }
}
