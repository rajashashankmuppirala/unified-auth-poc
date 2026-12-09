package com.shashank.unifiedauth.gateway.bff;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.shashank.unifiedauth.gateway.GatewayFlowTest;
import com.shashank.unifiedauth.gateway.security.bff.BffProperties;
import com.shashank.unifiedauth.gateway.security.bff.BffSessionService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.http.HttpHeaders;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/** T156, T157, T159, T160, T161: the BFF chains, CSRF, session status, logout and the /ui-api mirror, with the real security chains and a recording upstream. */
@SpringBootTest(properties = {"uagp.bff.enabled=true", "uagp.bff.client-secret=test-only-secret", "uagp.bff.ssl-bundle="})
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import({GatewayFlowTest.Stubs.class, BffChainTest.FixedSession.class})
class BffChainTest {

    static final AtomicReference<String> TOKEN = new AtomicReference<>();

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        int port = GatewayFlowTest.UPSTREAM.getAddress().getPort();
        r.add("uagp.destinations.service-a", () -> "http://127.0.0.1:" + port + "/service-a");
        r.add("uagp.destinations.service-b", () -> "http://127.0.0.1:" + port + "/service-b");
        r.add("uagp.destinations.identity-api", () -> "http://127.0.0.1:" + port);
    }

    /** stands in for the server-side authorized-client record: the "session token" is whatever the test sets */
    @TestConfiguration
    static class FixedSession {
        @Bean @Primary BffSessionService fixedSessionService(BffProperties p) {
            return new BffSessionService(p, null, null) {
                @Override public String accessToken(Authentication principal, HttpServletRequest request, HttpServletResponse response) { return TOKEN.get(); }
                @Override public Optional<OAuth2AuthorizedClient> peek(Authentication principal, HttpServletRequest request) { return Optional.empty(); }
                @Override public void forget(Authentication principal, HttpServletRequest request, HttpServletResponse response) { }
            };
        }
    }

    @Autowired MockMvc mvc;

    @BeforeEach void reset() { TOKEN.set(null); GatewayFlowTest.SEEN.set(null); GatewayFlowTest.PATH.set(null); GatewayFlowTest.EXCHANGES.clear(); GatewayFlowTest.FAIL.set(null); }

    static MockHttpServletRequestBuilder getB(String url, Object... vars) { return get(url, vars).with(bff()); }
    static MockHttpServletRequestBuilder postB(String url, Object... vars) { return post(url, vars).with(bff()); }

    static RequestPostProcessor bff() { return r -> { r.setServerName("bff.uagp.test"); r.setSecure(true); return r; }; }

    static RequestPostProcessor signedIn() {
        var user = new DefaultOidcUser(List.of(new SimpleGrantedAuthority("OIDC_USER")), new OidcIdToken("id-token-value", Instant.now(), Instant.now().plusSeconds(300), Map.of("sub", "usr_00000000-0000-0000-0000-000000000001", "name", "Alice")), "sub");
        var context = org.springframework.security.core.context.SecurityContextHolder.createEmptyContext();
        context.setAuthentication(new OAuth2AuthenticationToken(user, user.getAuthorities(), "uagp"));
        // a real HTTP session holding the security context: only chains that use sessions (the BFF chains) will see it
        return r -> { r.getSession(true).setAttribute(org.springframework.security.web.context.HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, context); return r; };
    }

    /** what the Angular app does: read the XSRF-TOKEN cookie from an earlier response and send it back as a cookie and an X-XSRF-TOKEN header */
    RequestPostProcessor xsrf(RequestPostProcessor session) throws Exception {
        var first = mvc.perform(getB("/bff/session").with(session)).andReturn().getResponse();
        String value = first.getHeaders("Set-Cookie").stream().filter(c -> c.startsWith("XSRF-TOKEN=")).map(c -> c.substring("XSRF-TOKEN=".length(), c.indexOf(';'))).findFirst().orElseThrow();
        return r -> { r.setCookies(new jakarta.servlet.http.Cookie("XSRF-TOKEN", value)); r.addHeader("X-XSRF-TOKEN", value); return r; };
    }

    MvcResult run(MockHttpServletRequestBuilder b) throws Exception { return mvc.perform(b).andReturn(); }

    @Test
    void anonymousStatusSaysSoAndIssuesTheReadableSecureXsrfCookie() throws Exception {
        var r = run(getB("/bff/session")).getResponse();
        assertThat(r.getStatus()).isEqualTo(200);
        assertThat(r.getContentAsString()).contains("\"authenticated\":false").contains("\"mode\":\"bff\"").doesNotContain("eyJ");
        String cookies = String.join(";", r.getHeaders("Set-Cookie"));
        assertThat(cookies).as(cookies).contains("XSRF-TOKEN=").contains("Secure");   // SameSite is checked on the real cookies in BffBrowserIT (the mock response does not render it)
        assertThat(cookies).as("the CSRF cookie must be readable by the page script (that is how Angular echoes it)").doesNotContain("XSRF-TOKEN=;").doesNotContainIgnoringCase("HttpOnly");
    }

    @Test
    void sessionRoutesAnswerJson401WithoutARedirectAndIgnoreACallerAuthorizationHeader() throws Exception {
        var plain = run(getB("/ui-api/projects")).getResponse();
        assertThat(plain.getStatus()).isEqualTo(401);
        assertThat(plain.getContentType()).contains("problem+json");
        assertThat(plain.getHeader("Location")).as("scripts and CLI callers are never redirected").isNull();
        assertThat(plain.getHeader("WWW-Authenticate")).isNull();
        var withBearer = run(getB("/ui-api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + GatewayFlowTest.user("openid", "project:read"))).getResponse();
        assertThat(withBearer.getStatus()).as("a bearer token is not a session credential").isEqualTo(401);
        assertThat(GatewayFlowTest.EXCHANGES).isEmpty();
        assertThat(run(getB("/bff/logout/")).getResponse().getStatus()).isNotEqualTo(302);
    }

    @Test
    void aSessionAloneNeverAuthorizesTheStatelessApiNamespace() throws Exception {
        TOKEN.set(GatewayFlowTest.user("openid", "project:read"));
        var viaApi = run(getB("/api/projects").with(signedIn()).header("Cookie", "__Host-uagp-bff=any-session-value")).getResponse();
        assertThat(viaApi.getStatus()).as("/api/** reads no cookie and keeps no session").isEqualTo(401);
        assertThat(viaApi.getHeader("Location")).isNull();
        assertThat(GatewayFlowTest.EXCHANGES).isEmpty();
        assertThat(viaApi.getHeaders("Set-Cookie")).as("the stateless chain never starts a session").noneMatch(c -> c.contains("__Host-uagp-bff"));
    }

    @Test
    void aStateChangingSessionRequestWithoutACsrfTokenIsRefusedAndWithOneItProceeds() throws Exception {
        TOKEN.set(GatewayFlowTest.user("openid", "project:write"));
        var refused = run(postB("/ui-api/projects").with(signedIn()).contentType("application/json").content("{\"name\":\"x\"}")).getResponse();
        assertThat(refused.getStatus()).isEqualTo(403);
        assertThat(GatewayFlowTest.EXCHANGES).as("nothing was exchanged or forwarded").isEmpty();
        var ok = run(postB("/ui-api/projects").with(signedIn()).with(xsrf(signedIn())).contentType("application/json").content("{\"name\":\"x\"}")).getResponse();
        var wrong = run(postB("/ui-api/projects").with(signedIn()).with(r -> { r.setCookies(new jakarta.servlet.http.Cookie("XSRF-TOKEN", "a")); r.addHeader("X-XSRF-TOKEN", "b"); return r; }).contentType("application/json").content("{\"name\":\"x\"}")).getResponse();
        assertThat(wrong.getStatus()).as("a token that does not match the cookie").isEqualTo(403);
        assertThat(ok.getStatus()).isEqualTo(200);
        assertThat(GatewayFlowTest.EXCHANGES).hasSize(1);
        assertThat(run(postB("/bff/logout").with(signedIn())).getResponse().getStatus()).as("logout is CSRF protected too").isEqualTo(403);
    }

    @Test
    void theMirrorRoutesGiveTheSameOutcomesAsTheBearerRoutesAndUseTheServerSideToken() throws Exception {
        String allowed = GatewayFlowTest.user("openid", "project:read"), tooWeak = GatewayFlowTest.user("openid", "report:read");
        TOKEN.set(allowed);
        var viaSession = run(getB("/ui-api/projects").with(signedIn()).header("Cookie", "browser-cookie=1")).getResponse();
        var viaBearer = mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + allowed)).andReturn().getResponse();
        assertThat(viaSession.getStatus()).isEqualTo(viaBearer.getStatus()).isEqualTo(200);
        var seen = GatewayFlowTest.SEEN.get();
        assertThat(seen.get("Authorization")).containsExactly("Bearer INTERNAL-service-a");
        assertThat(seen).doesNotContainKey("Cookie");
        assertThat(GatewayFlowTest.PATH.get()).startsWith("/service-a/api/projects");
        assertThat(GatewayFlowTest.EXCHANGES.get(0)).startsWith("service-a|project:read|usr_");
        assertThat(viaSession.getHeader("X-UAGP-Exchange")).isEqualTo("aud=service-a;outcome=issued");

        GatewayFlowTest.EXCHANGES.clear();
        TOKEN.set(tooWeak);
        var weakSession = run(getB("/ui-api/projects").with(signedIn())).getResponse();
        var weakBearer = mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + tooWeak)).andReturn().getResponse();
        assertThat(weakSession.getStatus()).isEqualTo(weakBearer.getStatus()).isEqualTo(403);
        assertThat(run(getB("/ui-api/not-a-route").with(signedIn())).getResponse().getStatus()).as("unlisted paths are denied here too").isEqualTo(403);
        assertThat(GatewayFlowTest.EXCHANGES).isEmpty();
    }

    @Test
    void aSessionWhoseTokenIsNoLongerValidEndsWithA401() throws Exception {
        TOKEN.set("not-a-jwt");
        var r = run(getB("/ui-api/projects").with(signedIn())).getResponse();
        assertThat(r.getStatus()).isEqualTo(401);
        assertThat(r.getContentAsString()).doesNotContain("not-a-jwt");
        assertThat(GatewayFlowTest.EXCHANGES).isEmpty();
    }

    @Test
    void statusShowsIdentityScopesAndRolesAndNeverATokenAndLogoutReturnsAOneTimeLink() throws Exception {
        TOKEN.set(GatewayFlowTest.user("openid", "project:read", "report:read"));
        var status = run(getB("/bff/session").with(signedIn())).getResponse().getContentAsString();
        assertThat(status).contains("\"authenticated\":true").contains("usr_00000000-0000-0000-0000-000000000001").contains("\"displayName\":\"Alice\"").contains("project:read").contains("\"roles\":[\"USER\"]");
        assertThat(status).doesNotContain("eyJ").doesNotContain("access_token").doesNotContain("id-token-value");

        var logout = run(postB("/bff/logout").with(signedIn()).with(xsrf(signedIn()))).getResponse();
        assertThat(logout.getStatus()).isEqualTo(200);
        String body = logout.getContentAsString();
        assertThat(body).contains("/bff/logout/central?ticket=").doesNotContain("id-token-value").doesNotContain("eyJ");
        String ticket = body.substring(body.indexOf("ticket=") + 7, body.indexOf('"', body.indexOf("ticket=")));
        var hop = run(getB("/bff/logout/central").param("ticket", ticket)).getResponse();
        assertThat(hop.getStatus()).isEqualTo(302);
        assertThat(hop.getHeader("Location")).startsWith("https://auth.uagp.test:9000/connect/logout?id_token_hint=id-token-value").contains("post_logout_redirect_uri=");
        assertThat(run(getB("/bff/logout/central").param("ticket", ticket)).getResponse().getHeader("Location")).as("single use").isEqualTo("/");
        assertThat(run(getB("/bff/logout/central").param("ticket", "forged")).getResponse().getHeader("Location")).isEqualTo("/");
    }

    @Test
    void loginStartsServerSideAuthorizationCodeWithPkceAndNoSecretAndOnlyTheKnownProviderHint() throws Exception {
        String location = run(getB("/oauth2/authorization/uagp")).getResponse().getHeader("Location");
        assertThat(location).startsWith("https://auth.uagp.test:9000/oauth2/authorize?").contains("response_type=code").contains("client_id=gateway-bff")
                .contains("code_challenge_method=S256").contains("code_challenge=").contains("state=").contains("nonce=").doesNotContain("client_secret").doesNotContain("test-only-secret").doesNotContain("idp=");
        assertThat(run(getB("/oauth2/authorization/uagp").param("idp", "keycloak")).getResponse().getHeader("Location")).contains("idp=keycloak");
        assertThat(run(getB("/oauth2/authorization/uagp").param("idp", "evil-provider")).getResponse().getHeader("Location")).doesNotContain("idp=");
    }

    @Test
    void theBffNamespacesExistOnlyOnTheBffHost() throws Exception {
        assertThat(mvc.perform(get("/bff/session")).andReturn().getResponse().getContentAsString()).as("app-a host").doesNotContain("\"mode\":\"bff\"");
        assertThat(mvc.perform(get("/oauth2/authorization/uagp")).andReturn().getResponse().getStatus()).isNotEqualTo(302);
        assertThat(mvc.perform(get("/ui-api/projects")).andReturn().getResponse().getStatus()).isNotEqualTo(401);
    }
}
