package com.shashank.unifiedauth.gateway.route;

import static org.springframework.cloud.gateway.server.mvc.handler.GatewayRouterFunctions.route;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.ServerResponse;
import org.springframework.web.servlet.function.ServerRequest;

/** Proxies the browser-facing sign-in endpoints to fixed origins on the backend network. */
@Configuration
@Profile("docker")
class SignInRoutes {

    private static final int MAX_FORM_BYTES = 64 * 1024;
    private static final Set<String> REQUEST_HEADERS = Set.of(
            "Accept", "Authorization", "Content-Type", "Cookie", "Origin", "Referer",
            "Access-Control-Request-Headers", "Access-Control-Request-Method", "X-Request-ID");
    private static final Set<String> RESPONSE_HEADERS = Set.of(
            "Content-Type", "Location", "Set-Cookie", "WWW-Authenticate",
            "Cache-Control", "Pragma", "Expires", "Vary", "Content-Security-Policy", "Referrer-Policy",
            "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Access-Control-Allow-Methods",
            "Access-Control-Allow-Headers", "Access-Control-Expose-Headers", "Access-Control-Max-Age");
    private static final Set<String> METHODS = Set.of("GET", "HEAD", "POST", "OPTIONS");
    private static final List<String> AUTH_PATHS = List.of(
            "/", "/login", "/logout", "/logout/complete", "/default-ui.css",
            "/oauth2/authorization/keycloak", "/login/oauth2/code/keycloak",
            "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server",
            "/oauth2/authorize", "/oauth2/token", "/oauth2/jwks", "/oauth2/revoke", "/userinfo", "/connect/logout");
    private static final List<String> IDP_PATHS = List.of(
            "/realms/uagp/protocol/openid-connect/auth", "/realms/uagp/protocol/openid-connect/logout",
            "/realms/uagp/login-actions/**", "/resources/**");

    private final SignInOrigin authorizationServer;
    private final SignInOrigin identityProvider;

    SignInRoutes(@Value("${uagp.auth.issuer-uri}") URI issuer,
                 @Value("${uagp.edge.idp-origin}") URI idp,
                 @Value("${uagp.edge.auth-upstream}") String authUpstream,
                 @Value("${uagp.edge.idp-upstream}") String idpUpstream, SslBundles bundles) {
        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2))
                .sslContext(bundles.getBundle("sign-in").createSslContext())
                .followRedirects(HttpClient.Redirect.NEVER).build();
        authorizationServer = new SignInOrigin(issuer, authUpstream, AUTH_PATHS, http);
        identityProvider = new SignInOrigin(idp, idpUpstream, IDP_PATHS, http);
    }

    @Bean
    RouterFunction<ServerResponse> signInRouter() {
        return authorizationServer.router("edge-authorization-server").and(identityProvider.router("edge-idp"));
    }

    @Bean
    @Order(0)
    SecurityFilterChain signInChain(HttpSecurity http) throws Exception {
        return http.securityMatcher(request -> authorizationServer.host.matches(request) || identityProvider.host.matches(request))
                // Browser forms and OAuth requests are checked by the proxied application.
                .csrf(csrf -> csrf.disable())
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(cache -> cache.disable())
                .authorizeHttpRequests(a -> a.requestMatchers(authorizationServer.routes, identityProvider.routes).permitAll()
                        .anyRequest().denyAll())
                .exceptionHandling(e -> e.accessDeniedHandler((req, res, failure) -> res.setStatus(404))
                        .authenticationEntryPoint((req, res, failure) -> res.setStatus(404)))
                .build();
    }

    private static final class SignInOrigin {
        private final HttpClient http;
        private final URI origin;
        private final String upstream;
        private final RequestMatcher host;
        private final RequestMatcher routes;

        SignInOrigin(URI origin, String upstream, List<String> paths, HttpClient http) {
            this.http = http;
            if (!"https".equals(origin.getScheme()) || origin.getHost() == null) {
                throw new IllegalArgumentException("The public sign-in origins must use HTTPS");
            }
            this.origin = origin;
            this.upstream = upstream;
            host = request -> origin.getHost().equalsIgnoreCase(request.getServerName());
            var matchesPath = new OrRequestMatcher(paths.stream()
                    .<RequestMatcher>map(PathPatternRequestMatcher.withDefaults()::matcher).toList());
            routes = request -> host.matches(request) && METHODS.contains(request.getMethod()) && matchesPath.matches(request);
        }

        RouterFunction<ServerResponse> router(String id) {
            return route(id).route(request -> routes.matches(request.servletRequest()), this::proxy).build();
        }

        private ServerResponse proxy(ServerRequest request) throws IOException {
            // Copy the original form body before servlet parameter parsing. Credentials must stay out of the URI.
            var incoming = request.servletRequest();
            String query = incoming.getQueryString();
            URI target = URI.create(upstream + incoming.getRequestURI() + (query == null ? "" : "?" + query));
            byte[] body = incoming.getInputStream().readNBytes(MAX_FORM_BYTES + 1);
            if (body.length > MAX_FORM_BYTES) return ServerResponse.status(413).build();
            var outgoing = HttpRequest.newBuilder(target)
                    .timeout(Duration.ofSeconds(10))
                    .header("X-Forwarded-Host", origin.getHost())
                    .header("X-Forwarded-Proto", "https")
                    .header("X-Forwarded-Port", Integer.toString(origin.getPort() < 0 ? 443 : origin.getPort()))
                    .method(incoming.getMethod(), body.length == 0
                            ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body));
            for (String header : REQUEST_HEADERS) {
                for (String value : Collections.list(incoming.getHeaders(header))) {
                    outgoing.header(header, value);
                }
            }
            try {
                var proxied = http.send(outgoing.build(), HttpResponse.BodyHandlers.ofInputStream());
                var response = ServerResponse.status(proxied.statusCode());
                for (String header : RESPONSE_HEADERS) {
                    var values = proxied.headers().allValues(header);
                    if (!values.isEmpty()) response.header(header, values.toArray(String[]::new));
                }
                return response.build((req, res) -> {
                    try (var stream = proxied.body()) {
                        if (!"HEAD".equals(req.getMethod())) stream.transferTo(res.getOutputStream());
                    }
                    return null;
                });
            } catch (java.net.http.HttpTimeoutException failure) {
                return ServerResponse.status(504).build();
            } catch (IOException failure) {
                return ServerResponse.status(502).build();
            } catch (InterruptedException failure) {
                Thread.currentThread().interrupt();
                return ServerResponse.status(503).build();
            }
        }
    }
}
