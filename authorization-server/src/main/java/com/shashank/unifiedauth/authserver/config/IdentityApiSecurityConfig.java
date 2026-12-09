package com.shashank.unifiedauth.authserver.config;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.shashank.unifiedauth.security.CallerAuthorizationManager;
import com.shashank.unifiedauth.security.InternalTokenValidators;
import com.shashank.unifiedauth.security.PlatformJwtAuthenticationConverter;
import com.shashank.unifiedauth.security.PlatformSecurityProperties;
import com.shashank.unifiedauth.security.ProblemResponses;
import java.util.Set;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Chain 2 (T102, FR-012, SEC-011): the identity API under {@code /api/**} (served on the private listener only). Internal tokens are checked with the
 * starter's own validator classes: issuer, timestamps, {@code typ}, audience {@code identity-api}, {@code token_use=internal}, allowed caller
 * {@code api-gateway}, plus the always-on presenter check against the connection certificate. The Authorization Server verifies its own tokens locally
 * with its own keys. Stateless; CSRF is off on this chain only because it reads no cookie and keeps no session.
 */
@Configuration
public class IdentityApiSecurityConfig {

    @Bean
    @Order(2)
    SecurityFilterChain identityApiChain(HttpSecurity http, JWKSource<SecurityContext> jwkSource, PlatformSecurityProperties props, CallerAuthorizationManager caller) throws Exception {
        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(new JOSEObjectType("at+jwt")));
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, jwkSource));
        NimbusJwtDecoder decoder = new NimbusJwtDecoder(processor);
        decoder.setJwtValidator(InternalTokenValidators.forService(props));
        http.securityMatcher("/api/**")
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .csrf(c -> c.disable())
            .requestCache(rc -> rc.disable())
            .authorizeHttpRequests(a -> a.anyRequest().access(caller))
            .oauth2ResourceServer(rs -> rs.jwt(j -> j.decoder(decoder).jwtAuthenticationConverter(new PlatformJwtAuthenticationConverter(Set.of("pat:manage", "identity:admin"))))
                    .authenticationEntryPoint(ProblemResponses.ENTRY_POINT).accessDeniedHandler(ProblemResponses.DENIED))
            .exceptionHandling(e -> e.authenticationEntryPoint(ProblemResponses.ENTRY_POINT).accessDeniedHandler(ProblemResponses.DENIED));
        return http.build();
    }
}
