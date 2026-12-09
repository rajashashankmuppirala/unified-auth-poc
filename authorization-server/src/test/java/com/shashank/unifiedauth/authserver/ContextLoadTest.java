package com.shashank.unifiedauth.authserver;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.ActiveProfiles;

@SpringBootTest
@ActiveProfiles("test")
class ContextLoadTest {

    @Autowired
    ApplicationContext context;

    @Test
    void contextLoadsWithoutReactiveStack() {
        assertThat(context).isNotNull();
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
