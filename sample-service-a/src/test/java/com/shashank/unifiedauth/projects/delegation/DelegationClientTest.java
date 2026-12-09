package com.shashank.unifiedauth.projects.delegation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.projects.ProblemException;
import com.shashank.unifiedauth.security.PlatformAuthenticationToken;
import com.shashank.unifiedauth.security.PlatformPrincipal;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;

/** T137: the exchange carries the incoming token only as the subject; the call to Service B carries only the NEW token; bounded timeouts; mapped failures. */
class DelegationClientTest {

    static final String INCOMING = "incoming.internal.token";
    HttpServer server;
    final List<String> tokenForms = new CopyOnWriteArrayList<>();
    final List<String> tokenAuthHeaders = new CopyOnWriteArrayList<>();
    final List<String> bAuthHeaders = new CopyOnWriteArrayList<>();
    volatile int tokenStatus = 200, bStatus = 200, bDelayMillis = 0;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/token", x -> {
            tokenAuthHeaders.add(String.valueOf(x.getRequestHeaders().getFirst("Authorization")));
            tokenForms.add(new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = (tokenStatus == 200 ? "{\"access_token\":\"NEW-SERVICE-B-TOKEN\",\"token_type\":\"Bearer\"}" : "{\"error\":\"invalid_target\"}").getBytes(StandardCharsets.UTF_8);
            x.getResponseHeaders().add("Content-Type", "application/json");
            x.sendResponseHeaders(tokenStatus, out.length);
            x.getResponseBody().write(out);
            x.close();
        });
        server.createContext("/service-b/api/reports", x -> {
            bAuthHeaders.add(String.valueOf(x.getRequestHeaders().getFirst("Authorization")));
            try { Thread.sleep(bDelayMillis); } catch (InterruptedException ignored) { }
            byte[] out = "[{\"id\":\"rpt-1\"}]".getBytes(StandardCharsets.UTF_8);
            x.getResponseHeaders().add("Content-Type", "application/json");
            x.sendResponseHeaders(bStatus, out.length);
            x.getResponseBody().write(out);
            x.close();
        });
        server.setExecutor(java.util.concurrent.Executors.newFixedThreadPool(4));      // a slow handler must not block the next request
        server.start();
        Jwt jwt = Jwt.withTokenValue(INCOMING).header("alg", "RS256").subject("usr_1").claim("principal_type", "user").claim("client_id", "api-gateway").claim("aud", List.of("service-a"))
                .claim("scope", List.of("project:read", "report:read")).issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
        SecurityContextHolder.getContext().setAuthentication(new PlatformAuthenticationToken(jwt, List.of(), PlatformPrincipal.from(jwt)));
    }

    @AfterEach
    void stop() { server.stop(0); SecurityContextHolder.clearContext(); }

    DelegationClient client(Duration read) {
        String base = "http://127.0.0.1:" + server.getAddress().getPort();
        return new DelegationClient(new DelegationProperties("service-a", "test-only-secret", base + "/token", base + "/service-b", Duration.ofSeconds(1), read));
    }

    @Test
    void theExchangeNamesTheCallerTheAudienceAndOnlyTheRequestedScopeAndTheIncomingTokenGoesNowhereElse() {
        DelegationClient c = client(Duration.ofSeconds(2));
        String token = c.delegatedToken("report:read");
        assertThat(token).isEqualTo("NEW-SERVICE-B-TOKEN");
        String form = tokenForms.get(0);
        assertThat(form).contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange").contains("audience=service-b").doesNotContain("client_id=")
                .contains("scope=report%3Aread").contains("subject_token=" + INCOMING).doesNotContain("actor_token").doesNotContain("resource=");
        assertThat(tokenAuthHeaders).containsExactly("Basic " + java.util.Base64.getEncoder()
                .encodeToString("service-a:test-only-secret".getBytes(StandardCharsets.UTF_8)));
        var reports = c.callServiceB(token, HttpMethod.GET, "/api/reports", null, new ParameterizedTypeReference<List<Map<String, Object>>>() { });
        assertThat(reports).hasSize(1);
        assertThat(bAuthHeaders).containsExactly("Bearer NEW-SERVICE-B-TOKEN");
        assertThat(String.join(" ", bAuthHeaders)).as("the incoming token is never forwarded").doesNotContain(INCOMING);
    }

    @Test
    void aMachineTokenRequestCarriesNoSubjectAtAll() {
        client(Duration.ofSeconds(2)).machineToken("report:system");
        assertThat(tokenForms.get(0)).contains("grant_type=client_credentials").contains("scope=report%3Asystem").doesNotContain("subject_token").doesNotContain(INCOMING).doesNotContain("usr_1");
    }

    @Test
    void aRefusedExchangeIsA403AndAFailingServerIs503() {
        DelegationClient c = client(Duration.ofSeconds(2));
        tokenStatus = 403;
        assertThatThrownBy(() -> c.delegatedToken("report:read")).isInstanceOfSatisfying(ProblemException.class, e -> assertThat(e.status()).isEqualTo(HttpStatus.FORBIDDEN));
        tokenStatus = 500;
        assertThatThrownBy(() -> c.delegatedToken("report:read")).isInstanceOfSatisfying(ProblemException.class, e -> assertThat(e.status()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE));
    }

    @Test
    void aSlowTargetTimesOutAs504WithinTheBoundAndAFailingOneIs502() {
        DelegationClient c = client(Duration.ofMillis(400));
        bDelayMillis = 1500;
        long start = System.nanoTime();
        assertThatThrownBy(() -> c.callServiceB("t", HttpMethod.GET, "/api/reports", null, new ParameterizedTypeReference<List<Map<String, Object>>>() { }))
                .isInstanceOfSatisfying(ProblemException.class, e -> assertThat(e.status()).isEqualTo(HttpStatus.GATEWAY_TIMEOUT));
        assertThat(Duration.ofNanos(System.nanoTime() - start)).as("bounded by the read timeout, not by the target").isLessThan(Duration.ofMillis(1400));
        bDelayMillis = 0; bStatus = 500;
        assertThatThrownBy(() -> c.callServiceB("t", HttpMethod.GET, "/api/reports", null, new ParameterizedTypeReference<List<Map<String, Object>>>() { }))
                .isInstanceOfSatisfying(ProblemException.class, e -> assertThat(e.status()).isEqualTo(HttpStatus.BAD_GATEWAY));
    }

    @Test
    void anUnreachableAuthorizationServerIs503() {
        DelegationClient c = client(Duration.ofSeconds(1));
        server.stop(0);
        assertThatThrownBy(() -> c.delegatedToken("report:read")).isInstanceOfSatisfying(ProblemException.class, e -> assertThat(e.status()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE));
    }
}
