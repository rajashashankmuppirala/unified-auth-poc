package com.shashank.unifiedauth.authserver;

import static com.shashank.unifiedauth.authserver.FlowSupport.basic;
import static com.shashank.unifiedauth.authserver.FlowSupport.map;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** T102 to T106 against the real server: identity API through real exchanged tokens, PAT exchange, introspection, role changes taking effect at once. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PatApiFlowTest {

    static final String GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
    static final String AT = "urn:ietf:params:oauth:token-type:access_token";
    static final String PAT_TYPE = "urn:uagp:params:oauth:token-type:pat";
    @Autowired MockMvc mvc;
    FlowSupport flow;
    X509Certificate gateway;

    @BeforeEach void setUp() throws Exception { flow = new FlowSupport(mvc); gateway = FlowSupport.workloadCertificate("api-gateway"); }

    String exchange(String subject, String type, String audience, String scope) throws Exception {
        MvcResult r = mvc.perform(post("/oauth2/token").param("grant_type", GRANT).param("client_id", "api-gateway").param("subject_token", subject).param("subject_token_type", type)
                .param("audience", audience).param("scope", scope).with(FlowSupport.privateListener(gateway))).andReturn();
        assertThat(r.getResponse().getStatus()).as(r.getResponse().getContentAsString()).isEqualTo(200);
        return (String) map(r.getResponse().getContentAsString()).get("access_token");
    }

    MvcResult exchangeRaw(String subject, String type, String audience, String scope) throws Exception {
        return mvc.perform(post("/oauth2/token").param("grant_type", GRANT).param("client_id", "api-gateway").param("subject_token", subject).param("subject_token_type", type)
                .param("audience", audience).param("scope", scope).with(FlowSupport.privateListener(gateway))).andReturn();
    }

    /** an identity-api token for the user, obtained exactly as the Gateway does it */
    String identityToken(String user, String password, String userScopes, String scope) throws Exception {
        return exchange(flow.accessToken(user, password, userScopes), AT, "identity-api", scope);
    }

    MvcResult api(MockHttpServletRequestBuilder b, String token) throws Exception {
        if (token != null) b.header(HttpHeaders.AUTHORIZATION, "Bearer " + token);
        return mvc.perform(b.with(FlowSupport.privateListener(gateway))).andReturn();
    }

    String create(String bearer, String name, String scopes) throws Exception {
        MvcResult r = api(post("/api/pats").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"" + name + "\",\"scopes\":[" + scopes + "]}"), bearer);
        assertThat(r.getResponse().getStatus()).as(r.getResponse().getContentAsString()).isEqualTo(201);
        return (String) map(r.getResponse().getContentAsString()).get("token");
    }

    @Test
    void createListUseAndRevokeThroughTheRealChain() throws Exception {
        String alice = identityToken("alice", "test-only-alice-pw", "openid project:read project:write report:read pat:manage", "pat:manage");
        MvcResult created = api(post("/api/pats").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"ci\",\"scopes\":[\"project:read\",\"report:read\"]}"), alice);
        assertThat(created.getResponse().getStatus()).isEqualTo(201);
        assertThat(created.getResponse().getHeader("Cache-Control")).contains("no-store");
        Map<String, Object> body = map(created.getResponse().getContentAsString());
        String token = (String) body.get("token"), id = (String) body.get("id");
        assertThat(token).matches("^pat_[0-9a-f]{16}_[A-Za-z0-9_-]{43}$");
        assertThat(body).containsEntry("status", "ACTIVE").containsEntry("userId", "usr_00000000-0000-0000-0000-000000000001");
        String list = api(get("/api/pats"), alice).getResponse().getContentAsString();
        assertThat(list).contains(id, "\"lookupId\"").doesNotContain(token).doesNotContain("token\"").doesNotContain("hash").doesNotContain(token.substring(21));
        String internal = exchange(token, PAT_TYPE, "service-a", "project:read");
        var claims = com.nimbusds.jwt.SignedJWT.parse(internal).getJWTClaimsSet();
        assertThat(claims.getStringClaim("source_type")).isEqualTo("pat");
        assertThat(claims.getStringClaim("origin_client_id")).isEqualTo("pat");
        assertThat(claims.getStringClaim("auth_method")).isEqualTo("pat");
        assertThat(claims.getStringClaim("source_ref")).isEqualTo(id);
        assertThat(claims.getSubject()).isEqualTo("usr_00000000-0000-0000-0000-000000000001");
        assertThat(claims.getStringListClaim("scope")).containsExactly("project:read");
        assertThat(api(delete("/api/pats/" + id), alice).getResponse().getStatus()).isEqualTo(204);
        assertThat(api(delete("/api/pats/" + id), alice).getResponse().getStatus()).as("idempotent").isEqualTo(204);
        assertThat(exchangeRaw(token, PAT_TYPE, "service-a", "project:read").getResponse().getStatus()).as("revoked at the next exchange").isEqualTo(400);
        assertThat(api(get("/api/pats"), alice).getResponse().getContentAsString()).contains("\"status\":\"REVOKED\"");
    }

    @Test
    void creationIsRefusedForScopesBeyondTheTokenTheUserOrThePolicy() throws Exception {
        String narrow = identityToken("alice", "test-only-alice-pw", "openid project:read pat:manage", "pat:manage");
        for (String bad : new String[] {"\"project:write\"", "\"report:read\"", "\"project:read\",\"project:write\"", "\"pat:manage\"", "\"identity:admin\"", "\"report:system\"", "\"openid\""}) {
            assertThat(api(post("/api/pats").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"n\",\"scopes\":[" + bad + "]}"), narrow).getResponse().getStatus()).as(bad).isEqualTo(403);
        }
        assertThat(api(get("/api/pats"), narrow).getResponse().getContentAsString()).as("nothing was created").doesNotContain("\"name\":\"n\"");
        String viewer = identityToken("victor", "test-only-victor-pw", "openid project:read pat:manage", "pat:manage");
        assertThat(api(post("/api/pats").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"v\",\"scopes\":[\"project:write\"]}"), viewer).getResponse().getStatus()).isEqualTo(403);
        assertThat(api(post("/api/pats").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"\",\"scopes\":[\"project:read\"]}"), narrow).getResponse().getStatus()).isEqualTo(400);
        assertThat(api(post("/api/pats").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"x\",\"scopes\":[\"project:read\"],\"owner\":\"usr_2\"}"), narrow).getResponse().getStatus()).as("unknown field").isEqualTo(400);
    }

    @Test
    void aPatCannotManagePatsAndNeitherCanAMachineOrAnotherUser() throws Exception {
        String alice = identityToken("alice", "test-only-alice-pw", "openid project:read pat:manage", "pat:manage");
        String token = create(alice, "bound", "\"project:read\"");
        MvcResult viaPat = exchangeRaw(token, PAT_TYPE, "identity-api", "pat:manage");
        assertThat(map(viaPat.getResponse().getContentAsString())).as("PATs never reach the identity API").containsEntry("error", "invalid_target");
        assertThat(map(exchangeRaw(flow.machineToken(), AT, "identity-api", "pat:manage").getResponse().getContentAsString())).containsEntry("error", "invalid_target");
        String bob = identityToken("bob", "test-only-bob-pw", "openid project:read pat:manage", "pat:manage");
        List<Map<String, Object>> aliceList = listOf(api(get("/api/pats"), alice));
        String aliceId = (String) aliceList.stream().filter(m -> "bound".equals(m.get("name"))).findFirst().orElseThrow().get("id");
        assertThat(api(delete("/api/pats/" + aliceId), bob).getResponse().getStatus()).as("another user's PAT looks absent").isEqualTo(404);
        assertThat(listOf(api(get("/api/pats"), bob))).extracting(m -> m.get("id")).doesNotContain(aliceId);
        assertThat(exchangeRaw(token, PAT_TYPE, "service-a", "project:read").getResponse().getStatus()).as("still active").isEqualTo(200);
    }

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> listOf(MvcResult r) throws Exception { return (List<Map<String, Object>>) (List<?>) FlowSupport.JSON.readValue(r.getResponse().getContentAsString(), List.class); }

    @Test
    void identityApiTokensAreRequiredInteractiveAndFromTheRightPresenter() throws Exception {
        assertThat(api(get("/api/pats"), null).getResponse().getStatus()).isEqualTo(401);
        String external = flow.accessToken("alice", "test-only-alice-pw", "openid project:read pat:manage");
        assertThat(api(get("/api/pats"), external).getResponse().getStatus()).as("an external token is not an identity token").isEqualTo(401);
        String serviceA = exchange(external, AT, "service-a", "project:read");
        assertThat(api(get("/api/pats"), serviceA).getResponse().getStatus()).as("wrong audience").isEqualTo(401);
        String identity = exchange(external, AT, "identity-api", "pat:manage");
        assertThat(api(get("/api/pats"), identity).getResponse().getStatus()).isEqualTo(200);
        MvcResult wrongPresenter = mvc.perform(get("/api/pats").header(HttpHeaders.AUTHORIZATION, "Bearer " + identity).with(FlowSupport.privateListener(FlowSupport.workloadCertificate("service-b")))).andReturn();
        assertThat(wrongPresenter.getResponse().getStatus()).as("a valid token presented by another workload").isEqualTo(403);
        assertThat(mvc.perform(get("/api/pats").header(HttpHeaders.AUTHORIZATION, "Bearer " + identity).with(FlowSupport.publicListener(gateway))).andReturn().getResponse().getStatus()).as("the public listener has no identity API").isEqualTo(404);
        assertThat(mvc.perform(get("/api/pats").header(HttpHeaders.AUTHORIZATION, "Bearer " + identity)).andReturn().getResponse().getStatus()).isEqualTo(404);
    }

    @Test
    void adminOperationsNeedTheScopeAndTheRoleAndRoleChangesBiteOnTheNextRequest() throws Exception {
        String aliceExternal = flow.accessToken("alice", "test-only-alice-pw", "openid project:read project:write pat:manage identity:admin");
        assertThat(map(exchangeRaw(aliceExternal, AT, "identity-api", "identity:admin").getResponse().getContentAsString())).as("a user is never issued identity:admin").containsEntry("error", "invalid_scope");
        String aliceIdentity = exchange(aliceExternal, AT, "identity-api", "pat:manage");
        assertThat(api(get("/api/admin/pats"), aliceIdentity).getResponse().getStatus()).as("pat:manage is not identity:admin").isEqualTo(403);
        String carol = identityToken("carol", "test-only-carol-pw", "openid project:read project:write pat:manage identity:admin", "identity:admin");
        assertThat(api(get("/api/admin/pats"), carol).getResponse().getStatus()).isEqualTo(200);
        // bob creates a PAT with write, then the administrator makes him a viewer: the PAT loses write at the next exchange
        String bob = identityToken("bob", "test-only-bob-pw", "openid project:read project:write pat:manage", "pat:manage");
        String token = create(bob, "bob-write", "\"project:read\",\"project:write\"");
        assertThat(exchangeRaw(token, PAT_TYPE, "service-a", "project:read project:write").getResponse().getStatus()).isEqualTo(200);
        String bobId = "usr_00000000-0000-0000-0000-000000000002";
        assertThat(api(put("/api/admin/users/" + bobId + "/roles").contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[\"VIEWER\"]}"), carol).getResponse().getStatus()).isEqualTo(204);
        MvcResult after = exchangeRaw(token, PAT_TYPE, "service-a", "project:read project:write");
        assertThat(map(after.getResponse().getContentAsString())).as("write is gone on the very next exchange").containsEntry("error", "invalid_scope");
        assertThat(exchangeRaw(token, PAT_TYPE, "service-a", "project:read").getResponse().getStatus()).isEqualTo(200);
        api(put("/api/admin/users/" + bobId + "/roles").contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[\"USER\"]}"), carol);
        // disabling the owner stops the PAT at once; enabling restores it
        assertThat(api(post("/api/admin/users/" + bobId + "/disable"), carol).getResponse().getStatus()).isEqualTo(204);
        assertThat(exchangeRaw(token, PAT_TYPE, "service-a", "project:read").getResponse().getStatus()).isEqualTo(400);
        assertThat(api(post("/api/admin/users/" + bobId + "/enable"), carol).getResponse().getStatus()).isEqualTo(204);
        assertThat(exchangeRaw(token, PAT_TYPE, "service-a", "project:read").getResponse().getStatus()).isEqualTo(200);
        // the administrator revokes any PAT
        String id = (String) listOf(api(get("/api/admin/pats"), carol)).stream().filter(m -> "bob-write".equals(m.get("name"))).findFirst().orElseThrow().get("id");
        assertThat(api(delete("/api/admin/pats/" + id), carol).getResponse().getStatus()).isEqualTo(204);
        assertThat(exchangeRaw(token, PAT_TYPE, "service-a", "project:read").getResponse().getStatus()).isEqualTo(400);
        assertThat(api(delete("/api/admin/pats/patid_missing"), carol).getResponse().getStatus()).isEqualTo(404);
    }

    @Test
    void theLastAdministratorCannotBeRemovedOrDisabled() throws Exception {
        String carol = identityToken("carol", "test-only-carol-pw", "openid pat:manage identity:admin", "identity:admin");
        String carolId = "usr_00000000-0000-0000-0000-000000000004";
        assertThat(api(put("/api/admin/users/" + carolId + "/roles").contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[\"USER\"]}"), carol).getResponse().getStatus()).isEqualTo(409);
        assertThat(api(post("/api/admin/users/" + carolId + "/disable"), carol).getResponse().getStatus()).isEqualTo(409);
        assertThat(api(put("/api/admin/users/" + carolId + "/roles").contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[\"SUPERUSER\"]}"), carol).getResponse().getStatus()).isEqualTo(400);
        assertThat(api(put("/api/admin/users/usr_nobody/roles").contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[\"USER\"]}"), carol).getResponse().getStatus()).isEqualTo(404);
    }

    @Test
    void introspectionAnswersForPatsAndNeverLeaksTheSecret() throws Exception {
        String alice = identityToken("alice", "test-only-alice-pw", "openid project:read pat:manage", "pat:manage");
        String token = create(alice, "intro", "\"project:read\"");
        MvcResult active = mvc.perform(post("/oauth2/introspect").header(HttpHeaders.AUTHORIZATION, basic("gateway-bff", "test-only-bff-secret")).param("token", token).with(FlowSupport.privateListener(null))).andReturn();
        Map<String, Object> m = map(active.getResponse().getContentAsString());
        assertThat(m).containsEntry("active", true).containsEntry("sub", "usr_00000000-0000-0000-0000-000000000001").containsEntry("auth_method", "pat").containsEntry("principal_type", "user");
        assertThat(m.get("scope")).isEqualTo("project:read");
        assertThat(active.getResponse().getContentAsString()).doesNotContain(token).doesNotContain(token.substring(21));
        for (String bad : new String[] {"pat_0123456789abcdef_" + "A".repeat(43), token.substring(0, token.length() - 1) + (token.endsWith("A") ? "B" : "A"), "pat_garbage"}) {
            MvcResult r = mvc.perform(post("/oauth2/introspect").header(HttpHeaders.AUTHORIZATION, basic("gateway-bff", "test-only-bff-secret")).param("token", bad).with(FlowSupport.privateListener(null))).andReturn();
            assertThat(map(r.getResponse().getContentAsString())).as("unknown, altered and malformed look the same").containsOnlyKeys("active").containsEntry("active", false);
        }
    }

    @Test
    void anExpiredPatIsRefusedAndAShortLivedOneWorksUntilItExpires() throws Exception {
        String alice = identityToken("alice", "test-only-alice-pw", "openid project:read pat:manage", "pat:manage");
        String expiresAt = java.time.Instant.now().plusSeconds(2).toString();
        MvcResult r = api(post("/api/pats").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"short\",\"scopes\":[\"project:read\"],\"expiresAt\":\"" + expiresAt + "\"}"), alice);
        assertThat(r.getResponse().getStatus()).isEqualTo(201);
        String token = (String) map(r.getResponse().getContentAsString()).get("token");
        assertThat(exchangeRaw(token, PAT_TYPE, "service-a", "project:read").getResponse().getStatus()).isEqualTo(200);
        Thread.sleep(2500);
        assertThat(exchangeRaw(token, PAT_TYPE, "service-a", "project:read").getResponse().getStatus()).isEqualTo(400);
        assertThat(api(post("/api/pats").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"far\",\"scopes\":[\"project:read\"],\"expiresAt\":\"" + java.time.Instant.now().plus(java.time.Duration.ofDays(91)) + "\"}"), alice).getResponse().getStatus()).isEqualTo(400);
    }
}
