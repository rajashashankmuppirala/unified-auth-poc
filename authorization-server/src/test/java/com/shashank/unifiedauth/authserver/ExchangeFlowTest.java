package com.shashank.unifiedauth.authserver;

import static com.shashank.unifiedauth.authserver.FlowSupport.basic;
import static com.shashank.unifiedauth.authserver.FlowSupport.map;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.security.cert.X509Certificate;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** RFC 8693 exchange against the real server: real PKCE tokens as subjects, real signatures, the real policy, the private listener only. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ExchangeFlowTest {

    static final String GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
    static final String AT = "urn:ietf:params:oauth:token-type:access_token";
    @Autowired MockMvc mvc;
    FlowSupport flow;
    X509Certificate gatewayCert;

    @BeforeEach
    void setUp() throws Exception { flow = new FlowSupport(mvc); gatewayCert = FlowSupport.workloadCertificate("api-gateway"); }

    MockHttpServletRequestBuilder exchange(String subject, String audience, String scope) {
        MockHttpServletRequestBuilder b = post("/oauth2/token").param("grant_type", GRANT).param("client_id", "api-gateway").param("subject_token", subject)
                .param("subject_token_type", AT).param("audience", audience);
        return scope == null ? b : b.param("scope", scope);
    }

    MvcResult run(MockHttpServletRequestBuilder b) throws Exception { return mvc.perform(b.with(FlowSupport.privateListener(gatewayCert))).andReturn(); }

    JWTClaimsSet verified(String jwt) throws Exception {
        SignedJWT s = SignedJWT.parse(jwt);
        JWKSet jwks = JWKSet.parse(mvc.perform(get("/oauth2/jwks")).andReturn().getResponse().getContentAsString());
        assertThat(s.verify(new RSASSAVerifier(jwks.getKeyByKeyId(s.getHeader().getKeyID()).toRSAKey()))).isTrue();
        assertThat(s.getHeader().getType().getType()).isEqualTo("at+jwt");
        return s.getJWTClaimsSet();
    }

    private String error(MvcResult r) throws Exception { return (String) map(r.getResponse().getContentAsString()).get("error"); }

    @Test
    void anExternalUserTokenIsExchangedForAServiceATokenOfProfileC() throws Exception {
        String external = flow.accessToken("alice", "test-only-alice-pw", "openid project:read report:read");
        MvcResult r = run(exchange(external, "service-a", "project:read report:read"));
        assertThat(r.getResponse().getStatus()).as(r.getResponse().getContentAsString()).isEqualTo(200);
        Map<String, Object> body = map(r.getResponse().getContentAsString());
        assertThat(body).containsEntry("issued_token_type", AT).containsEntry("token_type", "Bearer").doesNotContainKey("refresh_token");
        assertThat(((String) body.get("scope")).split(" ")).containsExactlyInAnyOrder("project:read", "report:read");
        JWTClaimsSet c = verified((String) body.get("access_token"));
        assertThat(c.getIssuer()).isEqualTo("https://auth.uagp.test:9000");
        assertThat(c.getAudience()).containsExactly("service-a");
        assertThat(c.getSubject()).isEqualTo("usr_00000000-0000-0000-0000-000000000001");
        assertThat(c.getStringClaim("client_id")).isEqualTo("api-gateway");
        assertThat(c.getStringClaim("token_use")).isEqualTo("internal");
        assertThat(c.getStringClaim("principal_type")).isEqualTo("user");
        assertThat(c.getStringClaim("origin_client_id")).isEqualTo("spa-app-a");
        assertThat(c.getStringClaim("source_type")).isEqualTo("oauth");
        assertThat(c.getStringClaim("auth_method")).isEqualTo("interactive");
        assertThat(c.getStringListClaim("roles")).containsExactly("USER");
        assertThat(c.getJSONObjectClaim("act")).containsEntry("sub", "api-gateway");
        assertThat(c.getExpirationTime().getTime() - c.getIssueTime().getTime()).isLessThanOrEqualTo(120_000L);
        assertThat(c.getClaim("cnf")).as("binding mode is off").isNull();
    }

    @Test
    void theSameExternalTokenCanBeExchangedForServiceBWithItsOwnScopes() throws Exception {
        String external = flow.accessToken("alice", "test-only-alice-pw", "openid report:read report:generate");
        JWTClaimsSet c = verified((String) map(run(exchange(external, "service-b", "report:generate")).getResponse().getContentAsString()).get("access_token"));
        assertThat(c.getAudience()).containsExactly("service-b");
        assertThat(c.getStringListClaim("scope")).containsExactly("report:generate");
    }

    @Test
    void aMachineTokenIsExchangedForProfileDAndNeverReachesServiceA() throws Exception {
        String machine = flow.machineToken();
        JWTClaimsSet c = verified((String) map(run(exchange(machine, "service-b", "report:read")).getResponse().getContentAsString()).get("access_token"));
        assertThat(c.getSubject()).isEqualTo("external-automation-client");
        assertThat(c.getStringClaim("principal_type")).isEqualTo("machine");
        assertThat(c.getStringClaim("auth_method")).isEqualTo("client_credentials");
        assertThat(c.getClaim("roles")).isNull();
        assertThat(error(run(exchange(machine, "service-a", "project:read")))).isEqualTo("invalid_scope");
        assertThat(error(run(exchange(machine, "identity-api", "pat:manage")))).isEqualTo("invalid_target");
    }

    @Test
    void scopeEscalationIsRefusedInFull() throws Exception {
        String viewer = flow.accessToken("victor", "test-only-victor-pw", "openid project:read report:read");
        assertThat(error(run(exchange(viewer, "service-a", "project:read project:write")))).isEqualTo("invalid_scope");
        assertThat(error(run(exchange(viewer, "service-b", "report:generate")))).isEqualTo("invalid_scope");
        String user = flow.accessToken("alice", "test-only-alice-pw", "openid project:read");
        assertThat(error(run(exchange(user, "service-a", "project:admin")))).isEqualTo("invalid_scope");
        assertThat(error(run(exchange(user, "service-a", "project:read report:system")))).isEqualTo("invalid_scope");
        assertThat(error(run(exchange(user, "service-a", null)))).as("a scope is required").isEqualTo("invalid_scope");
    }

    @Test
    void unknownOrNotPermittedAudiencesAreRefused() throws Exception {
        String user = flow.accessToken("alice", "test-only-alice-pw", "openid project:read pat:manage");
        for (String aud : new String[] {"service-c", "gateway-api", "auth-server", "service-a service-b"}) {
            MvcResult r = run(exchange(user, aud, "project:read"));
            assertThat(r.getResponse().getStatus()).as(aud).isGreaterThanOrEqualTo(400);
            assertThat(r.getResponse().getContentAsString()).as(aud).doesNotContain("access_token");
        }
        assertThat(error(run(exchange(user, "identity-api", "pat:manage")))).as("the token was issued by a PKCE flow, interactive").isNull();   // allowed: interactive user
    }

    @Test
    void subjectTokensThatAreNotExternalAccessTokensAreRefused() throws Exception {
        Map<String, Object> tokens = flow.pkceTokens("alice", "test-only-alice-pw", "openid project:read");
        String external = (String) tokens.get("access_token");
        assertThat(error(run(exchange((String) tokens.get("id_token"), "service-a", "project:read")))).as("ID token").isEqualTo("invalid_request");
        assertThat(error(run(exchange("not-a-token", "service-a", "project:read")))).isEqualTo("invalid_request");
        String tampered = external.substring(0, external.length() - 4) + (external.endsWith("AAAA") ? "BBBB" : "AAAA");
        assertThat(error(run(exchange(tampered, "service-a", "project:read")))).as("tampered").isEqualTo("invalid_request");
        String internal = (String) map(run(exchange(external, "service-a", "project:read")).getResponse().getContentAsString()).get("access_token");
        assertThat(error(run(exchange(internal, "service-a", "project:read")))).as("an internal token is not a subject").isEqualTo("invalid_request");
    }

    @Test
    void aRevokedSubjectTokenCanNoLongerBeExchanged() throws Exception {
        String external = flow.accessToken("alice", "test-only-alice-pw", "openid project:read");
        assertThat(run(exchange(external, "service-a", "project:read")).getResponse().getStatus()).isEqualTo(200);
        mvc.perform(post("/oauth2/revoke").param("client_id", "spa-app-a").param("token", external)).andReturn();
        MvcResult after = run(exchange(external, "service-a", "project:read"));
        assertThat(after.getResponse().getStatus()).isEqualTo(400);
        assertThat(error(after)).isEqualTo("invalid_request");
    }

    @Test
    void theExchangeIsRefusedOnThePublicListenerAndForUnauthorizedClients() throws Exception {
        String external = flow.accessToken("alice", "test-only-alice-pw", "openid project:read");
        MvcResult publicPort = mvc.perform(exchange(external, "service-a", "project:read").with(FlowSupport.publicListener(gatewayCert))).andReturn();
        assertThat(error(publicPort)).isEqualTo("unauthorized_client");
        MvcResult external_client = mvc.perform(post("/oauth2/token").header(HttpHeaders.AUTHORIZATION, basic("external-automation-client", "test-only-automation-secret"))
                .param("grant_type", GRANT).param("subject_token", external).param("subject_token_type", AT).param("audience", "service-a").param("scope", "project:read")
                .with(FlowSupport.privateListener(null))).andReturn();
        assertThat(error(external_client)).isEqualTo("unauthorized_client");
        MvcResult intruder = mvc.perform(post("/oauth2/token").param("grant_type", GRANT).param("client_id", "intruder").param("subject_token", external)
                .param("subject_token_type", AT).param("audience", "service-a").param("scope", "project:read").with(FlowSupport.privateListener(FlowSupport.workloadCertificate("intruder")))).andReturn();
        assertThat(intruder.getResponse().getStatus()).isEqualTo(401);
        MvcResult wrongDn = mvc.perform(post("/oauth2/token").param("grant_type", GRANT).param("client_id", "api-gateway").param("subject_token", external)
                .param("subject_token_type", AT).param("audience", "service-a").param("scope", "project:read").with(FlowSupport.privateListener(FlowSupport.workloadCertificate("service-b")))).andReturn();
        assertThat(wrongDn.getResponse().getStatus()).as("service-b's certificate cannot act as api-gateway").isEqualTo(401);
    }

    @Test
    void malformedExchangeRequestsAreInvalidRequests() throws Exception {
        String external = flow.accessToken("alice", "test-only-alice-pw", "openid project:read");
        assertThat(error(run(exchange(external, "service-a", "project:read").param("resource", "https://evil.example")))).isEqualTo("invalid_request");
        assertThat(error(run(exchange(external, "service-a", "project:read").param("actor_token", "x")))).isEqualTo("invalid_request");
        assertThat(error(run(exchange(external, "service-a", "project:read").param("audience", "service-b")))).as("two audiences").isEqualTo("invalid_request");
        assertThat(error(run(exchange(external, "service-a", "project:read").param("requested_token_type", "urn:ietf:params:oauth:token-type:refresh_token")))).isEqualTo("invalid_request");
    }

    @Test
    void internalClientCredentialsAreForServiceAOnThePrivateListenerOnly() throws Exception {
        X509Certificate a = FlowSupport.workloadCertificate("service-a"), b = FlowSupport.workloadCertificate("service-b");
        MvcResult ok = mvc.perform(post("/oauth2/token").param("grant_type", "client_credentials").param("client_id", "service-a").param("scope", "report:system").with(FlowSupport.privateListener(a))).andReturn();
        assertThat(ok.getResponse().getStatus()).as(ok.getResponse().getContentAsString()).isEqualTo(200);
        JWTClaimsSet c = verified((String) map(ok.getResponse().getContentAsString()).get("access_token"));
        assertThat(c.getAudience()).containsExactly("service-b");
        assertThat(c.getSubject()).isEqualTo("service-a");
        assertThat(c.getStringClaim("token_use")).isEqualTo("internal");
        assertThat(c.getClaim("act")).isNull();
        MvcResult publicPort = mvc.perform(post("/oauth2/token").param("grant_type", "client_credentials").param("client_id", "service-a").param("scope", "report:system").with(FlowSupport.publicListener(a))).andReturn();
        assertThat(error(publicPort)).isEqualTo("unauthorized_client");
        MvcResult serviceB = mvc.perform(post("/oauth2/token").param("grant_type", "client_credentials").param("client_id", "service-b").with(FlowSupport.privateListener(b))).andReturn();
        assertThat(error(serviceB)).isEqualTo("unauthorized_client");
        MvcResult wrongScope = mvc.perform(post("/oauth2/token").param("grant_type", "client_credentials").param("client_id", "service-a").param("scope", "report:read").with(FlowSupport.privateListener(a))).andReturn();
        assertThat(error(wrongScope)).isEqualTo("invalid_scope");
    }

    @Test
    void discoveryPublishesTheMutualTlsAliasesAndKeepsTheIssuer() throws Exception {
        Map<String, Object> d = map(mvc.perform(get("/.well-known/openid-configuration")).andReturn().getResponse().getContentAsString());
        assertThat(d.get("issuer")).isEqualTo("https://auth.uagp.test:9000");
        @SuppressWarnings("unchecked") Map<String, Object> aliases = (Map<String, Object>) d.get("mtls_endpoint_aliases");
        assertThat(aliases).containsEntry("token_endpoint", "https://auth.uagp.internal:9443/oauth2/token").containsEntry("introspection_endpoint", "https://auth.uagp.internal:9443/oauth2/introspect");
    }
}
