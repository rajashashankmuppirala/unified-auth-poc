package com.shashank.unifiedauth.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.restclient.autoconfigure.RestTemplateAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

/** Role handling and back-off rules (T059, T062, T094): the chain exists for role service, backs off only to the NAMED bean, and a role is mandatory. */
class AutoConfigurationBackoffTest {

    @TempDir Path dir;

    WebApplicationContextRunner runner(String role) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12"); ks.load(null, null);
        Path file = dir.resolve("trust.p12");
        try (OutputStream out = Files.newOutputStream(file)) { ks.store(out, "changeit".toCharArray()); }
        return new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(SslAutoConfiguration.class, RestTemplateAutoConfiguration.class,
                        org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration.class, PlatformSecurityAutoConfiguration.class))
                .withUserConfiguration(WebSecurityEnabled.class)
                .withPropertyValues("spring.ssl.bundle.jks.keyserver.truststore.location=file:" + file, "spring.ssl.bundle.jks.keyserver.truststore.password=changeit",
                        "spring.ssl.bundle.jks.keyserver.truststore.type=PKCS12", "platform.security.role=" + role, "platform.security.ssl-bundle=keyserver",
                        "platform.security.issuer-uri=https://auth.uagp.test:9000", "platform.security.jwk-set-uri=https://auth.uagp.test:9000/oauth2/jwks", "platform.security.audience=service-a",
                        "platform.security.allowed-callers[0]=api-gateway", "platform.security.own-scopes[0]=project:read", "platform.security.workloads.api-gateway=CN=api-gateway,OU=workload,O=uagp");
    }

    @Configuration @EnableWebSecurity static class WebSecurityEnabled { }

    @Configuration
    static class OwnChain {
        @Bean(name = "platformSecurityFilterChain")
        SecurityFilterChain platformSecurityFilterChain(HttpSecurity http) throws Exception { return http.build(); }
    }

    @Configuration
    static class UnrelatedChain {
        @Bean
        @org.springframework.core.annotation.Order(1)
        SecurityFilterChain somethingElse(HttpSecurity http) throws Exception { return http.securityMatcher("/other/**").build(); }
    }

    @Test
    void roleServiceAlwaysRegistersTheChainAndTheValidators() throws Exception {
        runner("service").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasBean("platformSecurityFilterChain").hasSingleBean(org.springframework.security.oauth2.jwt.JwtDecoder.class).hasSingleBean(CallerAuthorizationManager.class);
        });
    }

    @Test
    void roleAuthorizationServerExposesTheValidatorsButRegistersNoChain() throws Exception {
        runner("authorization-server").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean("platformSecurityFilterChain").hasSingleBean(org.springframework.security.oauth2.jwt.JwtDecoder.class).hasSingleBean(CallerAuthorizationManager.class);
        });
    }

    @Test
    void roleGatewayHasNeitherChainNorDecoder() throws Exception {
        new WebApplicationContextRunner().withConfiguration(AutoConfigurations.of(SslAutoConfiguration.class, RestTemplateAutoConfiguration.class, PlatformSecurityAutoConfiguration.class))
                .withPropertyValues("platform.security.role=gateway").run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).doesNotHaveBean("platformSecurityFilterChain").doesNotHaveBean(org.springframework.security.oauth2.jwt.JwtDecoder.class).doesNotHaveBean(CallerAuthorizationManager.class);
                });
    }

    @Test
    void aMissingRoleStopsStartup() throws Exception {
        new WebApplicationContextRunner().withConfiguration(AutoConfigurations.of(PlatformSecurityAutoConfiguration.class)).run(ctx -> assertThat(ctx).hasFailed());
        runner("service").withPropertyValues("platform.security.role=").run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void theChainBacksOffOnlyToABeanWithThatExactName() throws Exception {
        runner("service").withUserConfiguration(OwnChain.class).run(ctx -> assertThat(ctx).hasNotFailed().getBeans(SecurityFilterChain.class).hasSize(1));
        runner("service").withUserConfiguration(UnrelatedChain.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasBean("platformSecurityFilterChain");     // an unrelated chain cannot remove protection
        });
    }
}
