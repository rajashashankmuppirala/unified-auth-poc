package com.shashank.unifiedauth.projects;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;

@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:svc-a-ctx;DB_CLOSE_DELAY=-1")
@Import(TestSupport.Keys.class)
class ContextLoadTest {

    @Autowired
    ApplicationContext context;

    @Test
    void contextLoadsWithTheSecurityChainRegistered() {
        assertThat(context).isNotNull();
        assertThat(context.containsBean("platformSecurityFilterChain")).as("a service always has the resource-server chain").isTrue();
    }
}
