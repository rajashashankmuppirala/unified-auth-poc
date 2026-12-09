package com.shashank.unifiedauth.authserver.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.apache.catalina.connector.Connector;
import org.apache.coyote.http11.Http11NioProtocol;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.web.filter.OncePerRequestFilter;

/** The private HTTP connector binds only to the backend network interface. */
@Configuration
public class PrivateListenerConfig {

    /** Paths each listener serves. Anything else gets 404 on that listener, whatever the security chains would say. */
    static final List<String> PRIVATE_PATHS = List.of("/oauth2/token", "/oauth2/introspect", "/api/", "/actuator/health");

    @Bean
    @ConditionalOnProperty(prefix = "uagp.listeners", name = "private-enabled", havingValue = "true")
    WebServerFactoryCustomizer<TomcatServletWebServerFactory> privateConnector(ListenerProperties props) {
        if (props.privateBindHost() == null || props.privateBindHost().isBlank()) {
            throw new IllegalStateException("Private listener requires a backend bind host");
        }
        return factory -> {
            Connector c = new Connector("org.apache.coyote.http11.Http11NioProtocol");
            c.setPort(props.privatePort());
            Http11NioProtocol p = (Http11NioProtocol) c.getProtocolHandler();
            // Bind to the address the private name resolves to (the backend network interface), so the edge network cannot reach this port at all (T052).
            try { p.setAddress(java.net.InetAddress.getByName(props.privateBindHost())); }
            catch (java.net.UnknownHostException e) { throw new IllegalStateException("Cannot resolve uagp.listeners.private-bind-host", e); }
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
                boolean allowed = isPrivate ? PRIVATE_PATHS.stream().anyMatch(p -> p.endsWith("/") ? path.startsWith(p) : path.equals(p) || path.startsWith(p + "/")) : !path.startsWith("/api/");
                if (!allowed) { res.sendError(HttpServletResponse.SC_NOT_FOUND); return; }
                chain.doFilter(req, res);
            }
        };
        FilterRegistrationBean<OncePerRequestFilter> reg = new FilterRegistrationBean<>(filter);
        reg.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
        return reg;
    }
}
