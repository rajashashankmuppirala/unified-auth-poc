package com.shashank.unifiedauth.authserver.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

/** A failed sign-in lands on a sign-in page that works (found by the browser suite: the failure URL used to answer 404). */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class LoginErrorPageTest {

    @Autowired MockMvc mvc;

    @Test
    void theFailureRedirectTargetRendersTheSignInFormWithAMessage() throws Exception {
        var r = mvc.perform(post("/login").with(csrf()).param("username", "alice").param("password", "wrong")).andReturn();
        assertThat(r.getResponse().getRedirectedUrl()).isEqualTo("/login?error");
        var page = mvc.perform(get("/login?error").session((org.springframework.mock.web.MockHttpSession) r.getRequest().getSession())).andReturn().getResponse();
        assertThat(page.getStatus()).isEqualTo(200);
        assertThat(page.getContentAsString()).contains("name=\"username\"").contains("name=\"password\"").contains("Invalid credentials");
    }

    @Test
    void theErrorPageIsPublicAndStillAForm() throws Exception {
        var page = mvc.perform(get("/login?error")).andReturn().getResponse();
        assertThat(page.getStatus()).isEqualTo(200);
        assertThat(page.getContentAsString()).contains("name=\"username\"");
    }
}
