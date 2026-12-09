package com.shashank.unifiedauth.gateway.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * The restricted administrative chain (T171, FR-050): {@code /actuator/**} only. Liveness ({@code health}, no details) is open; {@code metrics} and {@code prometheus} need the operations
 * credential (HTTP Basic, secret from the environment, held only as a bcrypt hash in memory). If no credential is configured, nothing but liveness is reachable. Stateless, no redirects,
 * and nothing else is exposed: the actuator exposure list is limited to those three endpoints, and every other endpoint stays disabled.
 */
@Configuration
public class ManagementChainConfig {

    @Bean
    @Order(3)
    SecurityFilterChain managementChain(HttpSecurity http, @Value("${MANAGEMENT_PASSWORD:}") String password) throws Exception {
        var encoder = org.springframework.security.crypto.factory.PasswordEncoderFactories.createDelegatingPasswordEncoder();     // stores "{bcrypt}..."
        var users = password == null || password.isBlank() ? new InMemoryUserDetailsManager() : new InMemoryUserDetailsManager(User.withUsername("ops").password(encoder.encode(password)).roles("OPS").build());
        RequestMatcher actuator = r -> r.getRequestURI().substring(r.getContextPath().length()).startsWith("/actuator");
        http.securityMatcher(actuator)
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .userDetailsService(users)
            .httpBasic(b -> b.realmName("uagp-management"))
            .authorizeHttpRequests(a -> a.requestMatchers("/actuator/health", "/actuator/health/**").permitAll()
                    .requestMatchers("/actuator/metrics", "/actuator/metrics/**", "/actuator/prometheus").hasRole("OPS")
                    .anyRequest().denyAll());
        return http.build();
    }
}
