package com.shashank.unifiedauth.authserver;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.ObjectMapper;

/** Real-flow helpers for in-process tests: sign-in, PKCE, tokens, listener marking. No token is mocked. */
final class FlowSupport {

    static final String REDIRECT = "https://app-a.uagp.localhost:9444/callback";
    static final ObjectMapper JSON = new ObjectMapper();
    private final MockMvc mvc;

    FlowSupport(MockMvc mvc) { this.mvc = mvc; }

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(String s) throws Exception { return JSON.readValue(s, Map.class); }

    static String b64(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }
    static String verifier() { byte[] b = new byte[32]; new SecureRandom().nextBytes(b); return b64(b); }
    static String challenge(String v) throws Exception { return b64(MessageDigest.getInstance("SHA-256").digest(v.getBytes(StandardCharsets.US_ASCII))); }
    static String basic(String id, String secret) { return "Basic " + Base64.getEncoder().encodeToString((id + ":" + secret).getBytes(StandardCharsets.UTF_8)); }

    /** a request that arrived on the private listener */
    static RequestPostProcessor privateListener() {
        return req -> { req.setLocalPort(9101); return req; };
    }

    static RequestPostProcessor publicListener() {
        return req -> { req.setLocalPort(9100); return req; };
    }

    MockHttpSession login(String user, String password) throws Exception {
        MvcResult r = mvc.perform(post("/login").param("username", user).param("password", password).with(csrf())).andReturn();
        assertThat(r.getResponse().getRedirectedUrl()).as("login of %s", user).doesNotContain("error");
        return (MockHttpSession) r.getRequest().getSession(false);
    }

    /** a real external access token, obtained through the real PKCE flow */
    Map<String, Object> pkceTokens(String user, String password, String scope) throws Exception {
        MockHttpSession s = login(user, password);
        String v = verifier();
        UriComponentsBuilder b = UriComponentsBuilder.fromPath("/oauth2/authorize").queryParam("response_type", "code").queryParam("client_id", "spa-app-a")
                .queryParam("redirect_uri", REDIRECT).queryParam("scope", scope).queryParam("state", "st").queryParam("nonce", "nn")
                .queryParam("code_challenge", challenge(v)).queryParam("code_challenge_method", "S256");
        String redirect = mvc.perform(get(URI.create(b.build().encode().toUriString())).session(s)).andReturn().getResponse().getRedirectedUrl();
        String code = UriComponentsBuilder.fromUri(URI.create(redirect)).build().getQueryParams().getFirst("code");
        MvcResult t = mvc.perform(post("/oauth2/token").param("grant_type", "authorization_code").param("client_id", "spa-app-a").param("redirect_uri", REDIRECT)
                .param("code", code).param("code_verifier", v)).andReturn();
        assertThat(t.getResponse().getStatus()).as(t.getResponse().getContentAsString()).isEqualTo(200);
        return map(t.getResponse().getContentAsString());
    }

    String accessToken(String user, String password, String scope) throws Exception { return (String) pkceTokens(user, password, scope).get("access_token"); }

    String machineToken() throws Exception {
        MvcResult r = mvc.perform(post("/oauth2/token").header(HttpHeaders.AUTHORIZATION, basic("external-automation-client", "test-only-automation-secret"))
                .param("grant_type", "client_credentials").param("scope", "report:read")).andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        return (String) map(r.getResponse().getContentAsString()).get("access_token");
    }
}
