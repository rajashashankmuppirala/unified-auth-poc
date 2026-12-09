package com.shashank.unifiedauth.security;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;

/** T008: an empty servlet application that depends on the starter starts. */
class StarterRegistrationTest {

    @Test
    void aServletApplicationWithTheGatewayRoleStartsWithStarterRegistered() {
        new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(PlatformSecurityAutoConfiguration.class))
                .withPropertyValues("platform.security.role=gateway")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).hasSingleBean(PlatformSecurityAutoConfiguration.class);
                });
    }

    @Test
    void withoutARoleTheApplicationDoesNotStart() {
        new WebApplicationContextRunner().withConfiguration(AutoConfigurations.of(PlatformSecurityAutoConfiguration.class)).run(ctx -> assertThat(ctx).hasFailed());
    }
}
