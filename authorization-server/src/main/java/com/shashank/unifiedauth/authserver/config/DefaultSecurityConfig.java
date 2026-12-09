package com.shashank.unifiedauth.authserver.config;

import com.shashank.unifiedauth.authserver.identity.DiscardingAuthorizedClientRepository;
import com.shashank.unifiedauth.authserver.identity.FederatedIdentityService;
import com.shashank.unifiedauth.authserver.identity.FederatedLoginSuccessHandler;
import com.shashank.unifiedauth.authserver.identity.LocalUserDetailsService;
import java.util.HashSet;
import java.util.Set;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Chain 4 (T032, T035, T041): interactive sign-in. Server session in the cookie {@code __Host-uagp-as}, CSRF on, form
 * login plus (when configured) federated login. Not stateless and never globally exempt from CSRF.
 */
@Configuration
public class DefaultSecurityConfig {

    @Bean
    OAuth2AuthorizedClientRepository authorizedClientRepository() {
        return new DiscardingAuthorizedClientRepository();
    }

    /** shared by the framework (auth_time and logout lookups) and by the federated success handler */
    @Bean
    org.springframework.security.core.session.SessionRegistry sessionRegistry() {
        return new org.springframework.security.core.session.SessionRegistryImpl();
    }

    @Bean
    org.springframework.security.web.session.HttpSessionEventPublisher httpSessionEventPublisher() {
        return new org.springframework.security.web.session.HttpSessionEventPublisher();
    }

    @Bean
    UniformFailureHandler uniformFailureHandler() {
        return new UniformFailureHandler();
    }

    /** registration ids of configured upstream providers (empty when none is configured) */
    @Bean
    Set<String> federationRegistrationIds(ObjectProvider<ClientRegistrationRepository> repository) {
        Set<String> ids = new HashSet<>();
        ClientRegistrationRepository repo = repository.getIfAvailable();
        if (repo instanceof Iterable<?> registrations) {
            for (Object r : registrations) ids.add(((ClientRegistration) r).getRegistrationId());
        }
        return Set.copyOf(ids);
    }

    @Bean
    @Order(3)
    SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http, ObjectProvider<ClientRegistrationRepository> registrations,
                                                   FederatedIdentityService federation, LocalUserDetailsService localUsers, UniformFailureHandler failures, org.springframework.security.core.session.SessionRegistry sessionRegistry,
                                                   ObjectProvider<org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient<org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest>> upstreamTokens) throws Exception {
        http.authorizeHttpRequests(a -> a.requestMatchers("/login", "/error", "/logout/complete", "/actuator/health/**").permitAll().anyRequest().authenticated())
                .formLogin(f -> f.failureUrl("/login?error")      // makes the framework render the sign-in page at /login?error (a custom handler alone leaves that URL a 404)
                        .withObjectPostProcessor(new org.springframework.security.config.ObjectPostProcessor<org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter>() {
                            @Override public <O extends org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter> O postProcess(O filter) {
                                filter.setAuthenticationFailureHandler(failures);      // the uniform handler still decides what happens on a failure
                                return filter;
                            }
                        }))
                .logout(Customizer.withDefaults());
        if (registrations.getIfAvailable() != null) {
            http.oauth2Login(o -> o.successHandler(new FederatedLoginSuccessHandler(federation, localUsers, failures, sessionRegistry))
                    .failureUrl("/login?error")        // the last configurer decides the page generator's failure URL, so it is set here as well
                    .withObjectPostProcessor(new org.springframework.security.config.ObjectPostProcessor<org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter>() {
                        @Override public <O extends org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter> O postProcess(O filter) {
                            filter.setAuthenticationFailureHandler(failures);
                            return filter;
                        }
                    })
                    .tokenEndpoint(t -> t.accessTokenResponseClient(upstreamTokens.getObject())));
        }
        return http.build();
    }
}
