package com.shashank.unifiedauth.gateway.security.bff;

import com.shashank.unifiedauth.gateway.audit.GatewayEvents;
import com.shashank.unifiedauth.gateway.error.GatewayProblems;
import com.shashank.unifiedauth.gateway.route.RouteTable;
import com.shashank.unifiedauth.gateway.security.RouteAuthorizationManager;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.csrf.CsrfTokenRequestHandler;
import org.springframework.security.web.csrf.XorCsrfTokenRequestAttributeHandler;
import java.util.function.Supplier;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * The two BFF security chains (T156, FR-041, FR-042), present only with {@code uagp.bff.enabled=true} and only for the BFF host name. They sit BEFORE the stateless chains and
 * match disjoint namespaces, so nothing here can authorize {@code /api/**} and nothing in {@code /api/**} reads the session cookie:
 * <ul>
 *   <li><b>interactive browser navigation</b>: {@code /oauth2/authorization/**} and {@code /login/oauth2/code/**} (redirects are allowed here, and only here);</li>
 *   <li><b>BFF session API</b>: {@code /bff/**} and {@code /ui-api/**}, session cookie plus CSRF, JSON answers only, never a redirect.</li>
 * </ul>
 * CSRF is on in both (never globally disabled). The stateless OAuth2/PAT chain and the restricted administrative endpoints keep their own chains.
 */
@Configuration
@ConditionalOnProperty(prefix = "uagp.bff", name = "enabled", havingValue = "true")
public class BffChainConfig {

    private static RequestMatcher onHost(BffProperties p, String... prefixes) {
        return (HttpServletRequest r) -> {
            if (!p.host().equalsIgnoreCase(r.getServerName())) return false;
            String path = r.getRequestURI().substring(r.getContextPath().length());
            for (String prefix : prefixes) if (path.startsWith(prefix)) return true;
            return false;
        };
    }

    /** adds PKCE to every authorization request (also for this confidential client) and passes the single permitted federated hint through */
    static OAuth2AuthorizationRequestResolver resolver(ClientRegistrationRepository regs) {
        var base = new DefaultOAuth2AuthorizationRequestResolver(regs, "/oauth2/authorization");
        base.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
        return new OAuth2AuthorizationRequestResolver() {
            @Override public OAuth2AuthorizationRequest resolve(HttpServletRequest request) { return hint(request, base.resolve(request)); }
            @Override public OAuth2AuthorizationRequest resolve(HttpServletRequest request, String registrationId) { return hint(request, base.resolve(request, registrationId)); }
            private OAuth2AuthorizationRequest hint(HttpServletRequest request, OAuth2AuthorizationRequest r) {
                if (r == null || !"keycloak".equals(request.getParameter("idp"))) return r;       // only the one configured provider may be named
                return OAuth2AuthorizationRequest.from(r).additionalParameters(m -> m.put("idp", "keycloak")).build();
            }
        };
    }

    @Bean
    @Order(1)
    SecurityFilterChain bffLoginChain(HttpSecurity http, BffProperties p, ClientRegistrationRepository regs, OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> codeClient,
                                      GatewayEvents events) throws Exception {
        http.securityMatcher(onHost(p, "/oauth2/authorization/", "/login/oauth2/code/"))
            .authorizeHttpRequests(a -> a.anyRequest().authenticated())
            .oauth2Login(o -> o.authorizationEndpoint(ae -> ae.authorizationRequestResolver(resolver(regs)))
                    .tokenEndpoint(t -> t.accessTokenResponseClient(codeClient))
                    .successHandler((req, res, auth) -> { events.session("login", auth.getName(), "mode=bff"); res.sendRedirect("/"); })
                    .failureHandler((req, res, ex) -> { events.session("login_failed", "-", "mode=bff"); res.sendRedirect("/?signin=failed"); }));
        return http.build();
    }

    @Bean
    @Order(2)
    SecurityFilterChain bffSessionApiChain(HttpSecurity http, BffProperties p, RouteTable routes, GatewayEvents events, BffSessionService sessions, BffSessionPolicy policy,
                                           AuthenticationManager bearerAuthenticationManager) throws Exception {
        CookieCsrfTokenRepository csrfCookie = CookieCsrfTokenRepository.withHttpOnlyFalse();           // Angular reads XSRF-TOKEN and echoes it as X-XSRF-TOKEN
        csrfCookie.setCookieCustomizer(c -> c.secure(true).sameSite("Lax").path("/"));
        http.securityMatcher(onHost(p, "/bff/", "/ui-api/"))
            .csrf(c -> c.csrfTokenRepository(csrfCookie).csrfTokenRequestHandler(new SpaCsrfTokenRequestHandler()))
            .exceptionHandling(e -> e.authenticationEntryPoint((req, res, ex) -> BffProblems.write(res, 401, "Authentication is required.")).accessDeniedHandler(GatewayProblems.DENIED))
            .authorizeHttpRequests(a -> a.requestMatchers(HttpMethod.GET, "/bff/session", "/bff/logout/central").permitAll()
                    .requestMatchers("/bff/**").authenticated()
                    .anyRequest().access(new RouteAuthorizationManager(routes, events)))
            .addFilterAfter(new CsrfCookieFilter(), CsrfFilter.class)
            .addFilterBefore(new BffTokenAuthenticationFilter(sessions, policy, bearerAuthenticationManager), AuthorizationFilter.class);
        return http.build();
    }

    /** makes sure the XSRF-TOKEN cookie is issued on the first response of the session (the token is otherwise created lazily) */
    static final class CsrfCookieFilter extends OncePerRequestFilter {
        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws ServletException, IOException {
            CsrfToken token = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
            if (token != null) token.getToken();
            chain.doFilter(request, response);
        }
    }

    /**
     * The SPA arrangement of Spring Security's documentation: a token sent as a HEADER (what Angular does, read from the XSRF-TOKEN cookie) is compared as is, anything rendered into a
     * page would be XOR-masked against BREACH. The cookie repository above is what sets Secure, SameSite=Lax and the readable (non-HttpOnly) flag.
     */
    static final class SpaCsrfTokenRequestHandler implements CsrfTokenRequestHandler {
        private final CsrfTokenRequestHandler plain = new CsrfTokenRequestAttributeHandler();
        private final CsrfTokenRequestHandler xor = new XorCsrfTokenRequestAttributeHandler();

        @Override public void handle(HttpServletRequest request, HttpServletResponse response, Supplier<CsrfToken> csrfToken) { xor.handle(request, response, csrfToken); }

        @Override public String resolveCsrfTokenValue(HttpServletRequest request, CsrfToken csrfToken) {
            String header = request.getHeader(csrfToken.getHeaderName());
            return (header != null && !header.isBlank() ? plain : xor).resolveCsrfTokenValue(request, csrfToken);
        }
    }
}
