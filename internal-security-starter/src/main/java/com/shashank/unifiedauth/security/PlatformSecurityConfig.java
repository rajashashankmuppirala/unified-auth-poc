package com.shashank.unifiedauth.security;

import jakarta.servlet.Filter;
import java.util.Set;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.restclient.RestTemplateBuilder;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

/**
 * The validation machinery (T060, T062). The decoder and validators exist for roles {@code service} and {@code authorization-server}; the chain is
 * registered only for role {@code service}, always, and backs off ONLY to a bean NAMED {@code platformSecurityFilterChain}, so an unrelated chain
 * cannot silently remove protection.
 */
@Configuration
@EnableMethodSecurity
public class PlatformSecurityConfig {

    public static final String CHAIN_BEAN = "platformSecurityFilterChain";

    /** RS256 only; keys fetched from the configured JWKS endpoint and cached by the decoder. */
    @Bean
    @ConditionalOnMissingBean(JwtDecoder.class)
    @org.springframework.boot.autoconfigure.condition.ConditionalOnExpression("!'${platform.security.role:}'.equals('gateway')")
    JwtDecoder platformJwtDecoder(PlatformSecurityProperties props, RestTemplateBuilder restTemplates) {
        if (props.role() == PlatformSecurityProperties.Role.GATEWAY) throw new IllegalStateException("The gateway role has its own validators");
        var rest = restTemplates.connectTimeout(java.time.Duration.ofSeconds(2)).readTimeout(java.time.Duration.ofSeconds(5)).build();
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(props.jwkSetUri()).jwsAlgorithm(SignatureAlgorithm.RS256).validateType(false).restOperations(rest).build();
        decoder.setJwtValidator(InternalTokenValidators.forService(props));
        return decoder;
    }

    /** SEC-011: for role service, every JwtDecoder in the application also passes the starter's validators, whoever defined it (review IR-02). Static so it is ready before any decoder is created. */
    @Bean
    @ConditionalOnProperty(prefix = "platform.security", name = "role", havingValue = "service")
    static ValidatedJwtDecoderPostProcessor validatedJwtDecoderPostProcessor() {
        return new ValidatedJwtDecoderPostProcessor();
    }

    @Bean
    @org.springframework.boot.autoconfigure.condition.ConditionalOnExpression("!'${platform.security.role:}'.equals('gateway')")
    CallerAuthorizationManager callerAuthorizationManager() {
        return new CallerAuthorizationManager();
    }

    @Bean
    SecurityEventLogger securityEventLogger(org.springframework.core.env.Environment env) {
        return new SecurityEventLogger(env.getProperty("spring.application.name", "service"));
    }

    @Bean
    FilterRegistrationBean<Filter> correlationIdFilter() {
        FilterRegistrationBean<Filter> reg = new FilterRegistrationBean<>(new CorrelationIdFilter());
        reg.setOrder(Ordered.HIGHEST_PRECEDENCE + 20);
        return reg;
    }

    @Bean(name = CHAIN_BEAN)
    @ConditionalOnMissingBean(name = CHAIN_BEAN)
    @ConditionalOnProperty(prefix = "platform.security", name = "role", havingValue = "service")
    SecurityFilterChain platformSecurityFilterChain(HttpSecurity http, PlatformSecurityProperties props, CallerAuthorizationManager caller) throws Exception {
        PlatformJwtAuthenticationConverter converter = new PlatformJwtAuthenticationConverter(Set.copyOf(props.ownScopes()));
        http.sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .csrf(c -> c.disable())                                   // bearer-only, no cookies, no session: nothing for CSRF to protect
            .requestCache(rc -> rc.disable())
            .authorizeHttpRequests(a -> {
                var paths = PathPatternRequestMatcher.withDefaults();
                for (var route : props.callerRoutes()) {
                    a.requestMatchers(paths.matcher(route.path())).access(caller.forCaller(route.caller()));
                }
                a.anyRequest().access(props.defaultCaller() == null ? caller : caller.forCaller(props.defaultCaller()));
            })
            .oauth2ResourceServer(rs -> rs.jwt(j -> j.jwtAuthenticationConverter(converter)).authenticationEntryPoint(ProblemResponses.ENTRY_POINT).accessDeniedHandler(ProblemResponses.DENIED))
            .exceptionHandling(e -> e.authenticationEntryPoint(ProblemResponses.ENTRY_POINT).accessDeniedHandler(ProblemResponses.DENIED))
            .headers(h -> h.cacheControl(c -> { }));
        return http.build();
    }
}
