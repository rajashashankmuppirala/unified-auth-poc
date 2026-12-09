package com.shashank.unifiedauth.gateway.bff;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import com.shashank.unifiedauth.gateway.GatewayFlowTest;
import com.shashank.unifiedauth.gateway.security.bff.BffSessionController;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

/** T156: with the property off (the default) the BFF's beans, chains and routes do not exist. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(GatewayFlowTest.Stubs.class)
class BffDisabledTest {

    @Autowired ApplicationContext context;
    @Autowired MockMvc mvc;

    @Test
    void nothingOfTheBffExistsByDefault() throws Exception {
        assertThat(context.getBeansOfType(BffSessionController.class)).isEmpty();
        assertThat(context.getBeanNamesForType(org.springframework.security.oauth2.client.registration.ClientRegistrationRepository.class)).isEmpty();
        for (String path : new String[] {"/bff/session", "/oauth2/authorization/uagp", "/login/oauth2/code/uagp", "/ui-api/projects"}) {
            var r = mvc.perform(get(path).with(x -> { x.setServerName("bff.uagp.localhost"); return x; })).andReturn().getResponse();
            assertThat(r.getStatus()).as(path).isIn(404, 403);
            assertThat(r.getHeader("Location")).as(path).isNull();
        }
    }
}
