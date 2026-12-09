package com.shashank.unifiedauth.authserver.logout;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

/** T123: the return point after an upstream logout forwards only to exactly registered post-logout URIs. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class LogoutCompleteTest {

    @Autowired MockMvc mvc;

    @Test
    void forwardsToARegisteredUriWithState() throws Exception {
        var r = mvc.perform(get("/logout/complete").param("next", "http://app-a.uagp.localhost:8080/").param("state", "xyz")).andReturn().getResponse();
        assertThat(r.getRedirectedUrl()).isEqualTo("http://app-a.uagp.localhost:8080/?state=xyz");
    }

    @Test
    void refusesEveryOtherTargetSoItCannotBeAnOpenRedirect() throws Exception {
        for (String next : new String[] {"https://evil.example/", "http://app-a.uagp.localhost:8080/x", "http://app-a.uagp.localhost:8080/?a=b", "//evil.example", "javascript:alert(1)", ""}) {
            var r = mvc.perform(get("/logout/complete").param("next", next)).andReturn().getResponse();
            assertThat(r.getRedirectedUrl()).as(next).isEqualTo("/login?logout");
        }
        assertThat(mvc.perform(get("/logout/complete")).andReturn().getResponse().getRedirectedUrl()).isEqualTo("/login?logout");
    }

    @Test
    void discoveryAdvertisesTheEndSessionEndpoint() throws Exception {
        var body = mvc.perform(get("/.well-known/openid-configuration")).andReturn().getResponse().getContentAsString();
        assertThat(body).contains("\"end_session_endpoint\"").contains("/connect/logout");
    }
}
