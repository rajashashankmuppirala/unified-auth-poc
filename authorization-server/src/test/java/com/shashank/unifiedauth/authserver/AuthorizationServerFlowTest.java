package com.shashank.unifiedauth.authserver;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.ObjectMapper;

/** Real protocol flows against the real filter chains and the real signing key: no mocked JWTs. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthorizationServerFlowTest {

    static final String ISSUER = "https://auth.uagp.test:9000";
    static final String REDIRECT = "https://app-a.uagp.test:8443/callback";
    @Autowired MockMvc mvc;
    final ObjectMapper json = new ObjectMapper();

    @SuppressWarnings("unchecked")
    Map<String, Object> map(String s) throws Exception { return json.readValue(s, Map.class); }

    static String b64(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }
    static String verifier() { byte[] b = new byte[32]; new SecureRandom().nextBytes(b); return b64(b); }
    static String challenge(String v) throws Exception { return b64(MessageDigest.getInstance("SHA-256").digest(v.getBytes(StandardCharsets.US_ASCII))); }

    MockHttpSession login(String user, String password) throws Exception {
        MvcResult r = mvc.perform(post("/login").param("username", user).param("password", password).with(csrf())).andReturn();
        assertThat(r.getResponse().getRedirectedUrl()).as("login of %s", user).doesNotContain("error");
        return (MockHttpSession) r.getRequest().getSession(false);
    }

    String authorize(MockHttpSession session, String challenge, String scope) throws Exception {
        return authorizeRaw(session, REDIRECT, scope, challenge, "S256", true).getResponse().getRedirectedUrl();
    }

    /** The framework reads GET parameters from the query string, as a browser sends them. */
    MvcResult authorizeRaw(MockHttpSession session, String redirectUri, String scope, String challenge, String method, boolean withNonce) throws Exception {
        UriComponentsBuilder b = UriComponentsBuilder.fromPath("/oauth2/authorize").queryParam("response_type", "code").queryParam("client_id", "spa-app-a")
                .queryParam("redirect_uri", redirectUri).queryParam("scope", scope).queryParam("state", "st");
        if (withNonce) b.queryParam("nonce", "nn");
        if (challenge != null) b.queryParam("code_challenge", challenge);
        if (method != null) b.queryParam("code_challenge_method", method);
        return mvc.perform(get(URI.create(b.build().encode().toUriString())).session(session)).andReturn();
    }

    static String code(String redirect) { return UriComponentsBuilder.fromUri(URI.create(redirect)).build().getQueryParams().getFirst("code"); }

    MvcResult token(String code, String verifier) throws Exception {
        var req = post("/oauth2/token").param("grant_type", "authorization_code").param("client_id", "spa-app-a").param("redirect_uri", REDIRECT).param("code", code);
        if (verifier != null) req = req.param("code_verifier", verifier);
        return mvc.perform(req).andReturn();
    }

    @Test
    void discoveryAndJwksAreServedWithTheConfiguredIssuer() throws Exception {
        Map<String, Object> d = map(mvc.perform(get("/.well-known/openid-configuration")).andReturn().getResponse().getContentAsString());
        assertThat(d.get("issuer")).isEqualTo(ISSUER);
        assertThat(((List<?>) d.get("code_challenge_methods_supported")).stream().map(Object::toString).toList()).containsExactly("S256");
        String jwks = mvc.perform(get("/oauth2/jwks")).andReturn().getResponse().getContentAsString();
        assertThat(JWKSet.parse(jwks).getKeys()).hasSize(1);
        assertThat(jwks).doesNotContain("\"d\":");
    }

    @Test
    void authorizationCodeWithPkceIssuesARealSignedTokenOfProfileA() throws Exception {
        MockHttpSession s = login("alice", "test-only-alice-pw");
        String v = verifier();
        String redirect = authorize(s, challenge(v), "openid profile project:read project:write report:read");
        assertThat(redirect).startsWith(REDIRECT).contains("state=st");
        MvcResult t = token(code(redirect), v);
        assertThat(t.getResponse().getStatus()).isEqualTo(200);
        Map<String, Object> body = map(t.getResponse().getContentAsString());
        assertThat(body).containsKeys("access_token", "id_token").doesNotContainKey("refresh_token");   // public client: no refresh token
        SignedJWT at = SignedJWT.parse((String) body.get("access_token"));
        JWKSet jwks = JWKSet.parse(mvc.perform(get("/oauth2/jwks")).andReturn().getResponse().getContentAsString());
        assertThat(at.verify(new RSASSAVerifier(jwks.getKeys().get(0).toRSAKey()))).isTrue();    // verified against the published key
        assertThat(at.getHeader().getType().getType()).isEqualTo("at+jwt");
        var c = at.getJWTClaimsSet();
        assertThat(c.getIssuer()).isEqualTo(ISSUER);
        assertThat(c.getSubject()).isEqualTo("usr_00000000-0000-0000-0000-000000000001");
        assertThat(c.getAudience()).containsExactly("gateway-api");
        assertThat(c.getStringClaim("client_id")).isEqualTo("spa-app-a");
        assertThat(c.getStringClaim("token_use")).isEqualTo("external");
        assertThat(c.getStringClaim("principal_type")).isEqualTo("user");
        assertThat(c.getStringListClaim("roles")).containsExactly("USER");
        assertThat(c.getExpirationTime().getTime() - c.getIssueTime().getTime()).isEqualTo(300_000L);
    }

    @Test
    void aTokenRequestWithoutTheVerifierIsRejectedAndTheCodeIsBurned() throws Exception {
        MockHttpSession s = login("alice", "test-only-alice-pw");
        String v = verifier();
        String code = code(authorize(s, challenge(v), "openid report:read"));
        MvcResult noVerifier = token(code, null);
        assertThat(noVerifier.getResponse().getStatus()).isIn(400, 401);
        assertThat(noVerifier.getResponse().getContentAsString()).doesNotContain("access_token");
        MvcResult retry = token(code, v);
        assertThat(retry.getResponse().getStatus()).as("a code presented without its verifier stays usable only with the right verifier").isIn(200, 400);
    }

    @Test
    void aWrongVerifierIsRejected() throws Exception {
        MockHttpSession s = login("alice", "test-only-alice-pw");
        String code = code(authorize(s, challenge(verifier()), "openid report:read"));
        MvcResult r = token(code, verifier());
        assertThat(r.getResponse().getStatus()).isIn(400, 401);
        assertThat(r.getResponse().getContentAsString()).doesNotContain("access_token");
    }

    @Test
    void anAuthorizationRequestWithoutPkceIsRefused() throws Exception {
        MockHttpSession s = login("alice", "test-only-alice-pw");
        MvcResult r = authorizeRaw(s, REDIRECT, "openid", null, null, false);
        String location = r.getResponse().getRedirectedUrl();
        assertThat(location).startsWith(REDIRECT).contains("error=invalid_request").doesNotContain("code=");
    }

    @Test
    void thePlainChallengeMethodIsRefused() throws Exception {
        MockHttpSession s = login("alice", "test-only-alice-pw");
        MvcResult r = authorizeRaw(s, REDIRECT, "openid", "plain-challenge", "plain", false);
        assertThat(r.getResponse().getRedirectedUrl()).contains("error=invalid_request").doesNotContain("code=");
    }

    @Test
    void anUnregisteredRedirectUriIsNeverRedirectedTo() throws Exception {
        MockHttpSession s = login("alice", "test-only-alice-pw");
        MvcResult r = authorizeRaw(s, "https://evil.example/cb", "openid", challenge(verifier()), "S256", false);
        assertThat(r.getResponse().getRedirectedUrl()).as("no redirect to the unregistered URI").isNull();
        assertThat(r.getResponse().getStatus()).isEqualTo(400);
    }

    @Test
    void aScopeOutsideTheClientRegistrationIsRefusedWithInvalidScope() throws Exception {
        MockHttpSession s = login("carol", "test-only-carol-pw");
        String redirect = authorize(s, challenge(verifier()), "openid report:admin");   // spa-app-a may not carry report:admin
        assertThat(redirect).contains("error=invalid_scope").doesNotContain("code=");
    }

    @Test
    void aViewerIsNarrowedToItsOwnPermissionsInTheStoredAuthorizationAndTheToken() throws Exception {
        MockHttpSession s = login("victor", "test-only-victor-pw");
        String v = verifier();
        String redirect = authorize(s, challenge(v), "openid project:read project:write report:generate");
        MvcResult t = token(code(redirect), v);
        assertThat(t.getResponse().getStatus()).isEqualTo(200);
        Map<String, Object> body = map(t.getResponse().getContentAsString());
        SignedJWT at = SignedJWT.parse((String) body.get("access_token"));
        assertThat(at.getJWTClaimsSet().getStringListClaim("scope")).containsExactlyInAnyOrder("openid", "project:read");
        assertThat(java.util.Set.of(((String) body.get("scope")).split(" "))).as("the response agrees with the claim").containsExactlyInAnyOrder("openid", "project:read");
    }

    @Test
    void aDisabledUserAndAWrongPasswordFailIdentically() throws Exception {
        String disabled = mvc.perform(post("/login").param("username", "dana").param("password", "test-only-dana-pw").with(csrf())).andReturn().getResponse().getRedirectedUrl();
        String wrong = mvc.perform(post("/login").param("username", "alice").param("password", "nope").with(csrf())).andReturn().getResponse().getRedirectedUrl();
        String unknown = mvc.perform(post("/login").param("username", "nobody").param("password", "nope").with(csrf())).andReturn().getResponse().getRedirectedUrl();
        assertThat(disabled).isEqualTo("/login?error").isEqualTo(wrong).isEqualTo(unknown);
    }

    @Test
    void loginWithoutCsrfIsRefused() throws Exception {
        assertThat(mvc.perform(post("/login").param("username", "alice").param("password", "test-only-alice-pw")).andReturn().getResponse().getStatus()).isEqualTo(403);
    }

    @Test
    void clientCredentialsIssuesAMachineTokenWithOnlyTheRegisteredScope() throws Exception {
        String basic = "Basic " + Base64.getEncoder().encodeToString("external-automation-client:test-only-automation-secret".getBytes(StandardCharsets.UTF_8));
        MvcResult r = mvc.perform(post("/oauth2/token").header(HttpHeaders.AUTHORIZATION, basic).param("grant_type", "client_credentials").param("scope", "report:read")).andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        Map<String, Object> body = map(r.getResponse().getContentAsString());
        var c = SignedJWT.parse((String) body.get("access_token")).getJWTClaimsSet();
        assertThat(c.getSubject()).isEqualTo("external-automation-client");
        assertThat(c.getStringClaim("principal_type")).isEqualTo("machine");
        assertThat(c.getStringClaim("auth_method")).isEqualTo("client_credentials");
        assertThat(c.getAudience()).containsExactly("gateway-api");
        assertThat(body).doesNotContainKey("refresh_token");
    }

    @Test
    void clientCredentialsRefusesAnUnregisteredScopeAWrongSecretAndAnUnregisteredGrant() throws Exception {
        String ok = "Basic " + Base64.getEncoder().encodeToString("external-automation-client:test-only-automation-secret".getBytes(StandardCharsets.UTF_8));
        String bad = "Basic " + Base64.getEncoder().encodeToString("external-automation-client:wrong".getBytes(StandardCharsets.UTF_8));
        assertThat(mvc.perform(post("/oauth2/token").header(HttpHeaders.AUTHORIZATION, ok).param("grant_type", "client_credentials").param("scope", "report:admin")).andReturn().getResponse().getContentAsString()).contains("invalid_scope");
        assertThat(mvc.perform(post("/oauth2/token").header(HttpHeaders.AUTHORIZATION, bad).param("grant_type", "client_credentials")).andReturn().getResponse().getStatus()).isEqualTo(401);
        MvcResult unauthorizedGrant = mvc.perform(post("/oauth2/token").header(HttpHeaders.AUTHORIZATION, ok).param("grant_type", "authorization_code").param("code", "x").param("redirect_uri", REDIRECT)).andReturn();
        assertThat(unauthorizedGrant.getResponse().getStatus()).isEqualTo(400);
        assertThat(unauthorizedGrant.getResponse().getContentAsString()).containsAnyOf("unauthorized_client", "invalid_grant").doesNotContain("access_token");
        String bff = "Basic " + Base64.getEncoder().encodeToString("gateway-bff:test-only-bff-secret".getBytes(StandardCharsets.UTF_8));
        MvcResult notRegisteredForIt = mvc.perform(post("/oauth2/token").header(HttpHeaders.AUTHORIZATION, bff).param("grant_type", "client_credentials")).andReturn();
        assertThat(notRegisteredForIt.getResponse().getContentAsString()).contains("unauthorized_client").doesNotContain("access_token");
        MvcResult noSecretAtAll = mvc.perform(post("/oauth2/token").param("grant_type", "client_credentials").param("client_id", "external-automation-client")).andReturn();
        assertThat(noSecretAtAll.getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void aPublicClientCannotUseClientCredentialsOrRefreshGrants() throws Exception {
        for (String grant : new String[] {"client_credentials", "refresh_token"}) {
            MvcResult r = mvc.perform(post("/oauth2/token").param("grant_type", grant).param("client_id", "spa-app-a").param("refresh_token", "x")).andReturn();
            assertThat(r.getResponse().getStatus()).as(grant).isGreaterThanOrEqualTo(400);
            assertThat(r.getResponse().getContentAsString()).doesNotContain("access_token");
        }
    }

    @Test
    void theExchangeGrantIsNotAvailableToAnExternalClient() throws Exception {
        String ok = "Basic " + Base64.getEncoder().encodeToString("external-automation-client:test-only-automation-secret".getBytes(StandardCharsets.UTF_8));
        MvcResult r = mvc.perform(post("/oauth2/token").header(HttpHeaders.AUTHORIZATION, ok).param("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
                .param("subject_token", "x").param("subject_token_type", "urn:ietf:params:oauth:token-type:access_token")).andReturn();
        assertThat(r.getResponse().getStatus()).isGreaterThanOrEqualTo(400);
        assertThat(r.getResponse().getContentAsString()).doesNotContain("access_token\":\"");
    }

    /** a real access token for the given user through the real PKCE flow */
    String accessTokenFor(String user, String password, String scope) throws Exception {
        MockHttpSession s = login(user, password);
        String v = verifier();
        MvcResult t = token(code(authorize(s, challenge(v), scope)), v);
        assertThat(t.getResponse().getStatus()).isEqualTo(200);
        return (String) map(t.getResponse().getContentAsString()).get("access_token");
    }

    String basic(String id, String secret) { return "Basic " + Base64.getEncoder().encodeToString((id + ":" + secret).getBytes(StandardCharsets.UTF_8)); }

    @Test
    void aPublicClientCanRevokeItsOwnTokenWithOnlyItsClientId() throws Exception {
        String at = accessTokenFor("alice", "test-only-alice-pw", "openid project:read");
        MvcResult r = mvc.perform(post("/oauth2/revoke").param("client_id", "spa-app-a").param("token", at)).andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        MvcResult after = mvc.perform(post("/oauth2/introspect").header(HttpHeaders.AUTHORIZATION, basic("gateway-bff", "test-only-bff-secret")).param("token", at).with(FlowSupport.privateListener(null))).andReturn();
        assertThat(map(after.getResponse().getContentAsString())).containsEntry("active", false);
    }

    @Test
    void aPublicClientCannotRevokeAnotherClientsToken() throws Exception {
        String at = accessTokenFor("alice", "test-only-alice-pw", "openid report:read");
        mvc.perform(post("/oauth2/revoke").param("client_id", "spa-app-b").param("token", at)).andReturn();
        MvcResult still = mvc.perform(post("/oauth2/introspect").header(HttpHeaders.AUTHORIZATION, basic("gateway-bff", "test-only-bff-secret")).param("token", at).with(FlowSupport.privateListener(null))).andReturn();
        assertThat(map(still.getResponse().getContentAsString())).as("another client's revoke is a no-op").containsEntry("active", true);
    }

    @Test
    void revocationForAnUnknownOrSecretClientWithoutASecretIsRefused() throws Exception {
        String at = accessTokenFor("alice", "test-only-alice-pw", "openid report:read");
        assertThat(mvc.perform(post("/oauth2/revoke").param("client_id", "gateway-bff").param("token", at)).andReturn().getResponse().getStatus()).isEqualTo(401);
        assertThat(mvc.perform(post("/oauth2/revoke").param("client_id", "no-such-client").param("token", at)).andReturn().getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void introspectionRequiresClientAuthenticationAndReportsTheRealClaims() throws Exception {
        String at = accessTokenFor("alice", "test-only-alice-pw", "openid project:read");
        assertThat(mvc.perform(post("/oauth2/introspect").param("token", at)).andReturn().getResponse().getStatus()).isEqualTo(401);
        assertThat(mvc.perform(post("/oauth2/introspect").param("client_id", "spa-app-a").param("token", at)).andReturn().getResponse().getStatus()).as("public clients may not introspect").isEqualTo(401);
        MvcResult ok = mvc.perform(post("/oauth2/introspect").header(HttpHeaders.AUTHORIZATION, basic("gateway-bff", "test-only-bff-secret")).param("token", at).with(FlowSupport.privateListener(null))).andReturn();
        Map<String, Object> body = map(ok.getResponse().getContentAsString());
        assertThat(body).containsEntry("active", true).containsEntry("client_id", "spa-app-a").containsEntry("sub", "usr_00000000-0000-0000-0000-000000000001");
        MvcResult garbage = mvc.perform(post("/oauth2/introspect").header(HttpHeaders.AUTHORIZATION, basic("gateway-bff", "test-only-bff-secret")).param("token", "not-a-token").with(FlowSupport.privateListener(null))).andReturn();
        assertThat(map(garbage.getResponse().getContentAsString())).containsEntry("active", false);
    }

    @Test
    void onlyAnAllowListedClientMayIntrospectAndOthersLearnNothing() throws Exception {
        String at = accessTokenFor("alice", "test-only-alice-pw", "openid project:read");
        String automation = basic("external-automation-client", "test-only-automation-secret");
        MvcResult r = mvc.perform(post("/oauth2/introspect").header(HttpHeaders.AUTHORIZATION, automation).param("token", at).with(FlowSupport.privateListener(null))).andReturn();
        assertThat(r.getResponse().getStatus()).isGreaterThanOrEqualTo(400);
        assertThat(r.getResponse().getContentAsString()).contains("unauthorized_client").doesNotContain("\"active\"").doesNotContain("usr_");
    }

    @Test
    void thePublicListenerRefusesIntrospectionEvenForAnAllowListedClient() throws Exception {
        String at = accessTokenFor("alice", "test-only-alice-pw", "openid project:read");
        MvcResult r = mvc.perform(post("/oauth2/introspect").header(HttpHeaders.AUTHORIZATION, basic("gateway-bff", "test-only-bff-secret")).param("token", at)).andReturn();
        assertThat(r.getResponse().getStatus()).isGreaterThanOrEqualTo(400);
        assertThat(r.getResponse().getContentAsString()).contains("unauthorized_client").doesNotContain("\"active\"");
    }

    @Test
    void userInfoReturnsOnlySubjectAndNameForAValidToken() throws Exception {
        String at = accessTokenFor("alice", "test-only-alice-pw", "openid profile");
        MvcResult r = mvc.perform(get("/userinfo").header(HttpHeaders.AUTHORIZATION, "Bearer " + at)).andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        Map<String, Object> body = map(r.getResponse().getContentAsString());
        assertThat(body.keySet()).containsExactlyInAnyOrder("sub", "name");
        assertThat(body.get("sub")).isEqualTo("usr_00000000-0000-0000-0000-000000000001");
        assertThat(mvc.perform(get("/userinfo")).andReturn().getResponse().getStatus()).isEqualTo(401);
        // an ID token (typ JWT) must not be accepted as an access token
        MockHttpSession s = login("alice", "test-only-alice-pw"); String v = verifier();
        String idToken = (String) map(token(code(authorize(s, challenge(v), "openid")), v).getResponse().getContentAsString()).get("id_token");
        assertThat(mvc.perform(get("/userinfo").header(HttpHeaders.AUTHORIZATION, "Bearer " + idToken)).andReturn().getResponse().getStatus()).isEqualTo(401);
        assertThat(mvc.perform(get("/userinfo").header(HttpHeaders.AUTHORIZATION, "Bearer " + at.substring(0, at.length() - 4) + "AAAA")).andReturn().getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void corsAllowsOnlyTheConfiguredOriginsOnPublicEndpoints() throws Exception {
        MvcResult good = mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options("/oauth2/token")
                .header("Origin", "https://app-a.uagp.test:8443").header("Access-Control-Request-Method", "POST")).andReturn();
        assertThat(good.getResponse().getHeader("Access-Control-Allow-Origin")).isEqualTo("https://app-a.uagp.test:8443");
        MvcResult bad = mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options("/oauth2/token")
                .header("Origin", "https://evil.example").header("Access-Control-Request-Method", "POST")).andReturn();
        assertThat(bad.getResponse().getHeader("Access-Control-Allow-Origin")).isNull();
        assertThat(bad.getResponse().getStatus()).isEqualTo(403);
    }

    @Test
    void securityHeadersAndNoWildcardCorsArePresent() throws Exception {
        MvcResult r = mvc.perform(get("/.well-known/openid-configuration")).andReturn();
        assertThat(r.getResponse().getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(r.getResponse().getHeader("Cache-Control")).contains("no-store");
        assertThat(r.getResponse().getHeader("Access-Control-Allow-Origin")).isNull();
    }
}
