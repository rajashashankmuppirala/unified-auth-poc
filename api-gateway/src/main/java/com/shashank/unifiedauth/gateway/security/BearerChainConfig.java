package com.shashank.unifiedauth.gateway.security;

import com.shashank.unifiedauth.gateway.error.GatewayProblems;
import com.shashank.unifiedauth.gateway.route.RouteTable;
import com.shashank.unifiedauth.gateway.security.jwt.ExternalJwtValidators;
import java.time.Duration;
import org.springframework.boot.restclient.RestTemplateBuilder;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Chain 4 (T075): bearer authentication for {@code /api/**}. Standard {@code BearerTokenResolver} (query-string tokens off, several tokens refused), then one
 * provider per mechanism chosen by credential shape with NO fallback between them: {@code pat_}-prefixed values never reach the JWT path and vice versa.
 * Stateless, CSRF off for this chain only (no cookies are read), JSON errors, never a redirect.
 */
@Configuration
public class BearerChainConfig {

    /** RS256 only; keys over the configured bundle (server CA trust, hostname verification) */
    @Bean
    @org.springframework.context.annotation.Profile("!test")
    JwtDecoder externalJwtDecoder(AuthProperties props, SslBundles bundles, RestTemplateBuilder restTemplates) {
        var rest = restTemplates.sslBundle(bundles.getBundle(props.sslBundle())).connectTimeout(Duration.ofSeconds(2)).readTimeout(Duration.ofSeconds(5)).build();
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(props.jwkSetUri()).jwsAlgorithm(SignatureAlgorithm.RS256).validateType(false).restOperations(rest).build();
        decoder.setJwtValidator(ExternalJwtValidators.forIssuer(props.issuerUri()));
        return decoder;
    }

    @Bean
    AuthenticationManager bearerAuthenticationManager(JwtDecoder decoder, org.springframework.beans.factory.ObjectProvider<PatAuthenticator> pats, com.shashank.unifiedauth.gateway.audit.GatewayEvents events) {
        JwtAuthenticationProvider jwt = new JwtAuthenticationProvider(decoder);
        jwt.setJwtAuthenticationConverter(new GatewayJwtAuthenticationConverter());
        return authentication -> {
            String token = authentication instanceof BearerTokenAuthenticationToken b ? b.getToken() : null;
            if (token == null) throw new BadCredentialsException("no bearer token");
            String mechanism = token.startsWith("pat_") ? "pat" : "jwt";
            try {
                org.springframework.security.core.Authentication result;
                if (token.startsWith("pat_")) {
                    PatAuthenticator pat = pats.getIfAvailable();
                    if (pat == null) throw new BadCredentialsException("pat authentication is not available");
                    result = pat.authenticate(token);
                } else {
                    result = jwt.authenticate(authentication);
                }
                events.authentication("success", mechanism, result.getName());
                return result;
            } catch (AuthenticationServiceException e) {
                org.slf4j.LoggerFactory.getLogger(BearerChainConfig.class).warn("Credential could not be judged: {}", com.shashank.unifiedauth.gateway.exchange.TokenExchangeClient.describe(e));
                events.authentication("unavailable", mechanism, "-");
                throw new GatewayProblems.AuthenticationUnavailable("credential could not be judged");       // 503, not 401 (spec: the credential was not judged)
            } catch (GatewayProblems.AuthenticationUnavailable e) {
                events.authentication("unavailable", mechanism, "-");
                throw e;
            } catch (org.springframework.security.core.AuthenticationException e) {
                events.authentication("failure", mechanism, "-");
                throw e;
            }
        };
    }

    /** the standard resolver (header only; query and form tokens stay off) plus the rule that two Authorization headers are refused */
    static org.springframework.security.oauth2.server.resource.web.BearerTokenResolver singleCredentialResolver() {
        var standard = new org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver();
        return request -> {
            if (java.util.Collections.list(request.getHeaders("Authorization")).size() > 1) {
                throw new org.springframework.security.oauth2.core.OAuth2AuthenticationException(org.springframework.security.oauth2.server.resource.BearerTokenErrors.invalidRequest("Multiple credentials"));
            }
            return standard.resolve(request);
        };
    }

    @Bean
    @Order(4)
    SecurityFilterChain bearerChain(HttpSecurity http, AuthenticationManager bearerAuthenticationManager, RouteTable routes, com.shashank.unifiedauth.gateway.audit.GatewayEvents events) throws Exception {
        http.securityMatcher("/api/**")
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .csrf(c -> c.disable())                 // this chain reads no cookie and keeps no session
            .requestCache(rc -> rc.disable())
            .authorizeHttpRequests(a -> a.anyRequest().access(new RouteAuthorizationManager(routes, events)))
            .oauth2ResourceServer(rs -> rs.bearerTokenResolver(singleCredentialResolver()).authenticationManagerResolver(request -> bearerAuthenticationManager)
                    .authenticationEntryPoint(GatewayProblems.ENTRY_POINT).accessDeniedHandler(GatewayProblems.DENIED))
            .exceptionHandling(e -> e.authenticationEntryPoint(GatewayProblems.ENTRY_POINT).accessDeniedHandler(GatewayProblems.DENIED));
        return http.build();
    }

    /** Chains 5 and 6: static content is GET-only and public; anything else that is not an API route is answered 404 (deny-all). */
    @Bean
    @Order(5)
    SecurityFilterChain staticChain(HttpSecurity http, com.shashank.unifiedauth.gateway.web.SpaHostingFilter spaHosting) throws Exception {
        http.securityMatcher("/**")
            .addFilterAfter(spaHosting, org.springframework.security.web.access.intercept.AuthorizationFilter.class)
            .authorizeHttpRequests(a -> a.requestMatchers(org.springframework.http.HttpMethod.GET, "/**").permitAll().anyRequest().denyAll())
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .exceptionHandling(e -> e.accessDeniedHandler(GatewayProblems.NOT_FOUND).authenticationEntryPoint((q, r, x) -> r.sendError(404)))
            .csrf(c -> c.disable());
        return http.build();
    }
}
