package com.shashank.unifiedauth.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.Environment;

/** T007: the context loads with Spring Cloud compatibility verification left on. */
@SpringBootTest
@org.springframework.test.context.ActiveProfiles("test")
@org.springframework.context.annotation.Import(GatewayUnreachableTest.Stubs.class)
class ContextLoadTest {

    @Autowired
    ApplicationContext context;
    @Autowired
    Environment env;

    @Test
    void contextLoadsWithCompatibilityVerifierEnabled() {
        assertThat(context).isNotNull();
        // Never disabled to hide an incompatible dependency set.
        assertThat(env.getProperty("spring.cloud.compatibility-verifier.enabled", Boolean.class, true)).isTrue();
        assertThat(isPresent("org.springframework.web.reactive.DispatcherHandler")).isFalse();
    }

    private static boolean isPresent(String className) {
        try {
            Class.forName(className);
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }
}
