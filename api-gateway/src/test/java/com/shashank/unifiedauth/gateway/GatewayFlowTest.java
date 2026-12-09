package com.shashank.unifiedauth.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.shashank.unifiedauth.gateway.error.GatewayProblems;
import com.shashank.unifiedauth.gateway.exchange.TokenExchanger;
import com.shashank.unifiedauth.gateway.route.RouteProperties;
import com.shashank.unifiedauth.gateway.security.jwt.ExternalJwtValidators;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** T073-T081: the real chains, route authorization, header allowlists and error mapping, with real RS256 tokens and a recording upstream. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(GatewayFlowTest.Stubs.class)
public class GatewayFlowTest {

    public static final RSAKey KEY;
    public static final HttpServer UPSTREAM;
    public static final AtomicReference<Map<String, List<String>>> SEEN = new AtomicReference<>();
    public static final AtomicReference<String> PATH = new AtomicReference<>();
    public static final List<String> EXCHANGES = new CopyOnWriteArrayList<>();
    public static final AtomicReference<GatewayProblems.UpstreamFailure> FAIL = new AtomicReference<>();

    static {
        try {
            KEY = new RSAKeyGenerator(2048).keyID("t").generate();
            UPSTREAM = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            UPSTREAM.createContext("/", ex -> {
                Map<String, List<String>> h = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
                ex.getRequestHeaders().forEach(h::put);
                SEEN.set(h); PATH.set(ex.getRequestURI().toString());
                ex.getResponseHeaders().add("Set-Cookie", "SESSION=leak"); ex.getResponseHeaders().add("Content-Type", "application/json"); ex.getResponseHeaders().add("X-Powered-By", "x"); ex.getResponseHeaders().add("Server", "internal");
                byte[] body = "{\"ok\":true}".getBytes();
                ex.sendResponseHeaders(200, body.length); ex.getResponseBody().write(body); ex.close();
            });
            UPSTREAM.start();
        } catch (Exception e) { throw new ExceptionInInitializerError(e); }
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        int port = UPSTREAM.getAddress().getPort();
        r.add("uagp.destinations.service-a", () -> "http://127.0.0.1:" + port + "/service-a");
        r.add("uagp.destinations.service-b", () -> "http://127.0.0.1:" + port + "/service-b");
        r.add("uagp.destinations.identity-api", () -> "http://127.0.0.1:" + port);
    }

    // the stub upstream is shared by several test classes and ends with the test JVM

    @TestConfiguration
    public static class Stubs {
        @Bean JwtDecoder jwtDecoder() throws Exception {
            NimbusJwtDecoder d = NimbusJwtDecoder.withPublicKey(KEY.toRSAPublicKey()).signatureAlgorithm(SignatureAlgorithm.RS256).validateType(false).build();
            d.setJwtValidator(ExternalJwtValidators.forIssuer("https://auth.uagp.test:9000"));
            return d;
        }
        @Bean TokenExchanger exchanger() {
            return (auth, route) -> {
                EXCHANGES.add(route.audience() + "|" + String.join(" ", route.exchangeScopes()) + "|" + auth.gatewayPrincipal().id());
                if (FAIL.get() != null) throw FAIL.get();
                return new TokenExchanger.Result("INTERNAL-" + route.audience(), route.audience());
            };
        }
    }

    @Autowired MockMvc mvc;

    @BeforeEach void reset() { SEEN.set(null); PATH.set(null); EXCHANGES.clear(); FAIL.set(null); }

    static JWTClaimsSet.Builder claims(boolean machine, List<String> scopes) {
        Instant now = Instant.now();
        JWTClaimsSet.Builder b = new JWTClaimsSet.Builder().issuer("https://auth.uagp.test:9000").subject(machine ? "external-automation-client" : "usr_00000000-0000-0000-0000-000000000001")
                .audience("gateway-api").issueTime(Date.from(now)).notBeforeTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(300))).jwtID(UUID.randomUUID().toString())
                .claim("client_id", machine ? "external-automation-client" : "spa-app-a").claim("scope", scopes).claim("token_use", "external").claim("principal_type", machine ? "machine" : "user")
                .claim("auth_method", machine ? "client_credentials" : "interactive");
        if (!machine) b.claim("roles", List.of("USER"));
        return b;
    }

    static String sign(JWTClaimsSet c, String typ) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("t").type(typ == null ? null : new JOSEObjectType(typ)).build(), c);
        jwt.sign(new RSASSASigner(KEY));
        return jwt.serialize();
    }
    public static String user(String... scopes) throws Exception { return sign(claims(false, List.of(scopes)).build(), "at+jwt"); }
    static String machine(String... scopes) throws Exception { return sign(claims(true, List.of(scopes)).build(), "at+jwt"); }

    MvcResult call(MockHttpServletRequestBuilder b, String token) throws Exception {
        if (token != null) b.header(HttpHeaders.AUTHORIZATION, "Bearer " + token);
        return mvc.perform(b).andReturn();
    }

    @Test
    void anAuthenticatedPermittedCallIsExchangedAndForwardedWithOnlyTheInternalCredential() throws Exception {
        MvcResult r = call(get("/api/projects?audience=service-b&scope=project:admin&access_token=ignored").header("Cookie", "SESSION=browser").header("X-User-Id", "spoofed-admin").header("X-Principal", "carol")
                .header("X-Forwarded-For", "6.6.6.6").header("Forwarded", "for=6.6.6.6").header("X-Client-Cert", "spoof").header("X-Audience", "service-b").header("X-Scope", "project:admin")
                .header("X-Request-ID", "client-request-1234").header("Accept", "application/json"), user("openid", "project:read", "report:read"));
        assertThat(r.getResponse().getStatus()).as(r.getResponse().getContentAsString()).isEqualTo(200);
        var h = SEEN.get();
        assertThat(h.get("Authorization")).containsExactly("Bearer INTERNAL-service-a");
        assertThat(h).doesNotContainKeys("Cookie", "X-User-Id", "X-Principal", "X-Forwarded-For", "Forwarded", "X-Client-Cert", "X-Audience", "X-Scope");
        assertThat(h.get("X-Request-ID")).containsExactly("client-request-1234");
        assertThat(h.get("Accept")).containsExactly("application/json");
        assertThat(PATH.get()).startsWith("/service-a/api/projects");
        assertThat(EXCHANGES).containsExactly("service-a|project:read|usr_00000000-0000-0000-0000-000000000001");      // route table decided audience and scope, not the caller
        assertThat(r.getResponse().getHeader("Set-Cookie")).isNull();
        assertThat(r.getResponse().getHeader("Server")).isNull();
        assertThat(r.getResponse().getHeader("X-Powered-By")).isNull();
        assertThat(r.getResponse().getHeader("X-UAGP-Exchange")).isEqualTo("aud=service-a;outcome=issued");
        assertThat(r.getResponse().getHeader("X-Request-ID")).isEqualTo("client-request-1234");
        assertThat(r.getResponse().getContentAsString()).isEqualTo("{\"ok\":true}");
    }

    @Test
    void serviceBRoutesGoToServiceBAndAnInvalidRequestIdIsReplaced() throws Exception {
        MvcResult r = call(get("/api/reports/rpt-1").header("X-Request-ID", "bad id!"), machine("report:read"));
        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        assertThat(PATH.get()).isEqualTo("/service-b/api/reports/rpt-1");
        assertThat(SEEN.get().get("X-Request-ID").get(0)).matches("[A-Za-z0-9-]{8,64}").isNotEqualTo("bad id!");
        assertThat(EXCHANGES).containsExactly("service-b|report:read|external-automation-client");
    }

    @Test
    void aBodyIsForwardedOnPost() throws Exception {
        MvcResult r = call(post("/api/projects").contentType("application/json").content("{\"name\":\"n\"}"), user("project:write"));
        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        assertThat(PATH.get()).isEqualTo("/service-a/api/projects");
    }

    @Test
    void missingOrMalformedCredentialsGetAJson401WithAChallengeAndNoRedirect() throws Exception {
        MvcResult none = call(get("/api/projects"), null);
        assertThat(none.getResponse().getStatus()).isEqualTo(401);
        assertThat(none.getResponse().getHeader("WWW-Authenticate")).startsWith("Bearer");
        assertThat(none.getResponse().getContentType()).contains("problem+json");
        assertThat(none.getResponse().getHeader("Location")).isNull();
        assertThat(none.getResponse().getContentAsString()).doesNotContain("<html");
        for (String bad : new String[] {"not-a-jwt", "a.b.c", "pat_0123456789abcdef_" + "A".repeat(43)}) {
            MvcResult r = call(get("/api/projects"), bad);
            assertThat(r.getResponse().getStatus()).as(bad).isEqualTo(401);
            assertThat(r.getResponse().getHeader("WWW-Authenticate")).contains("invalid_token");
        }
        assertThat(call(get("/api/projects?access_token=" + user("project:read")), null).getResponse().getStatus()).as("a query-string token is not accepted").isEqualTo(401);
        MvcResult two = mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + user("project:read")).header(HttpHeaders.AUTHORIZATION, "Bearer " + user("project:read"))).andReturn();
        assertThat(two.getResponse().getStatus()).as("two credentials").isEqualTo(400);
        assertThat(EXCHANGES).isEmpty();
        assertThat(SEEN.get()).as("nothing was forwarded").isNull();
    }

    @Test
    void tokensThatAreNotExternalAccessTokensForTheGatewayAreRefused() throws Exception {
        String good = user("project:read");
        String tampered = good.substring(0, good.length() - 4) + (good.endsWith("AAAA") ? "BBBB" : "AAAA");
        String internal = sign(claims(false, List.of("project:read")).audience("service-a").claim("token_use", "internal").build(), "at+jwt");
        String idToken = sign(claims(false, List.of("openid")).claim("token_use", null).build(), "JWT");
        String wrongIssuer = sign(claims(false, List.of("project:read")).issuer("https://evil.example").build(), "at+jwt");
        String expired = sign(claims(false, List.of("project:read")).issueTime(Date.from(Instant.now().minusSeconds(900))).notBeforeTime(Date.from(Instant.now().minusSeconds(900))).expirationTime(Date.from(Instant.now().minusSeconds(600))).build(), "at+jwt");
        String noType = sign(claims(false, List.of("project:read")).build(), null);
        for (String bad : new String[] {tampered, internal, idToken, wrongIssuer, expired, noType}) {
            MvcResult r = call(get("/api/projects"), bad);
            assertThat(r.getResponse().getStatus()).isEqualTo(401);
            assertThat(r.getResponse().getContentAsString()).doesNotContain("eyJ").doesNotContain("audience").doesNotContain("expired");
        }
        assertThat(EXCHANGES).isEmpty();
    }

    @Test
    void authorizationFollowsTheRouteTable() throws Exception {
        assertThat(call(get("/api/projects"), user("openid")).getResponse().getStatus()).as("missing scope").isEqualTo(403);
        MvcResult scope = call(get("/api/projects"), user("openid"));
        assertThat(scope.getResponse().getHeader("WWW-Authenticate")).contains("insufficient_scope");
        assertThat(call(post("/api/projects"), machine("project:write")).getResponse().getStatus()).as("machines may not write").isEqualTo(403);
        assertThat(call(get("/api/pats"), user("pat:manage")).getResponse().getStatus()).as("a route that exists for jwt").isEqualTo(200);
        assertThat(call(get("/api/nothing"), user("project:read")).getResponse().getStatus()).as("unlisted path").isEqualTo(403);
        assertThat(call(get("/api/internal/reports/rebuild"), user("report:admin")).getResponse().getStatus()).as("internal paths have no route").isEqualTo(403);
        assertThat(call(post("/api/pats/abc"), user("pat:manage")).getResponse().getStatus()).as("POST is not a route on /api/pats/{id}").isEqualTo(403);
        assertThat(call(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete("/api/projects/prj-1"), user("project:write")).getResponse().getStatus()).as("unlisted method").isEqualTo(403);
        assertThat(call(get("/api/projects/../admin/pats"), user("project:read")).getResponse().getStatus()).isGreaterThanOrEqualTo(400);
    }

    @Test
    void exchangeFailuresMapToTheDocumentedStatusAndNothingIsForwarded() throws Exception {
        for (int[] c : new int[][] {{401, 401}, {403, 403}, {503, 503}}) {
            FAIL.set(new GatewayProblems.UpstreamFailure(c[0], "x"));
            SEEN.set(null);
            MvcResult r = call(get("/api/projects"), user("project:read"));
            assertThat(r.getResponse().getStatus()).isEqualTo(c[1]);
            assertThat(r.getResponse().getContentType()).contains("problem+json");
            assertThat(SEEN.get()).as("nothing reaches the service").isNull();
        }
    }

    @Test
    void otherPathsAreNotFoundAndStaticContentIsGetOnly() throws Exception {
        assertThat(mvc.perform(get("/nothing-here")).andReturn().getResponse().getStatus()).isEqualTo(404);
        assertThat(mvc.perform(post("/anything")).andReturn().getResponse().getStatus()).isEqualTo(404);
        assertThat(mvc.perform(get("/login")).andReturn().getResponse().getStatus()).as("the Gateway has no login page").isEqualTo(404);
    }
}
