package com.shashank.unifiedauth.tests.delegation;

import static com.shashank.unifiedauth.tests.delegation.DelegationSupport.*;
import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.Properties;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * T142 (FR-065, FR-060, AC-081). Service A is called DIRECTLY (as the Gateway, with its certificate) so that the Gateway's own use of the Authorization
 * Server cannot mask what Service A does. The host script scripts/test-service-errors.sh stops and pauses the Authorization Server between the tagged groups;
 * these tests only observe. Cases that need Service B to fail or stall cannot be produced here (both services share one Tomcat JVM, so stopping one stops
 * both); those two mappings (502, 504) are proven against a stub in DelegationClientTest and DelegationErrorHandlerTest.
 */
class ServiceCallErrorsIT {

    static final Path STATE = Path.of("/workspace/integration-tests/target/service-errors-state.properties");
    static final Duration BOUND = Duration.ofSeconds(8);           // 2 s connect / 5 s read for the exchange, plus margin (FR-060)

    private static void assertProblem(HttpResponse<String> r, int status) {
        assertThat(r.statusCode()).as(r.body()).isEqualTo(status);
        assertThat(r.headers().firstValue("content-type").orElse("")).contains("problem+json");
        assertThat(r.body()).as("no upstream detail").doesNotContain("uagp").doesNotContain("internal").doesNotContain("Connection refused").doesNotContain("9443").doesNotContain("eyJ").doesNotContain("Exception");
    }

    private static Properties state() throws Exception {
        Properties p = new Properties();
        try (InputStream in = Files.newInputStream(STATE)) { p.load(in); }
        return p;
    }

    /** a token for Service A and a project of the person's own, minted while everything is healthy */
    private static void prepare() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        var project = GW.post("/api/projects", alice, "{\"name\":\"svc-err-" + System.nanoTime() + "\",\"visibility\":\"PRIVATE\"}");
        assertThat(project.status()).isEqualTo(201);
        Properties p = new Properties();
        p.setProperty("project", (String) project.json().get("id"));
        p.setProperty("internal", internalForA(alice));
        Files.createDirectories(STATE.getParent());
        try (OutputStream out = Files.newOutputStream(STATE)) { p.store(out, "short-lived test token; deleted with target/"); }
    }

    private HttpResponse<String> generate(String project, String internal) throws Exception {
        return service("api-gateway.p12", "POST", "/service-a/api/projects/" + project + "/generate-report", internal, "{}");
    }

    @Test @Tag("cross")
    void anExchangeTheAuthorizationServerRefusesIsA403WithNoDetail() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        String project = (String) GW.post("/api/projects", alice, "{\"name\":\"svc-refused-" + System.nanoTime() + "\",\"visibility\":\"PRIVATE\"}").json().get("id");
        String internal = internalForA(alice);
        assertThat(generate(project, internal).statusCode()).as("control").isEqualTo(201);
        new OAuthTestClient().post("/oauth2/revoke", Map.of("client_id", "spa-app-a", "token", alice, "token_type_hint", "access_token"));
        assertProblem(generate(project, internal), 403);
    }

    @Test @Tag("cross")
    void aTargetThatRefusesWithAClientErrorIsPassedThroughAndAHiddenProjectIsA404() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        String internal = internalForA(alice);
        assertProblem(service("api-gateway.p12", "POST", "/service-a/api/projects/prj-does-not-exist/generate-report", internal, "{}"), 404);
        String bobPrivate = (String) GW.post("/api/projects", Gateway.userToken("bob", "USER_BOB_PASSWORD", USER_SCOPES), "{\"name\":\"bob-hidden-" + System.nanoTime() + "\",\"visibility\":\"PRIVATE\"}").json().get("id");
        assertProblem(generate(bobPrivate, internal), 404);
    }

    @Test @Tag("svc-prepare")
    void prepareCredentialsWhileHealthy() throws Exception { prepare(); }

    @Test @Tag("svc-down")
    void anAuthorizationServerThatIsStoppedIs503() throws Exception {
        Properties p = state();
        long start = System.nanoTime();
        assertProblem(generate(p.getProperty("project"), p.getProperty("internal")), 503);
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(BOUND);
    }

    @Test @Tag("svc-slow")
    void anAuthorizationServerThatAcceptsButNeverAnswersIs503WithinTheBound() throws Exception {
        Properties p = state();
        long start = System.nanoTime();
        assertProblem(generate(p.getProperty("project"), p.getProperty("internal")), 503);
        assertThat(Duration.ofNanos(System.nanoTime() - start)).as("the read timeout bounds the wait").isLessThan(BOUND);
    }

    @Test @Tag("svc-recovered")
    void everythingWorksAgainOnceTheAuthorizationServerIsBack() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        String project = (String) GW.post("/api/projects", alice, "{\"name\":\"svc-back-" + System.nanoTime() + "\",\"visibility\":\"PRIVATE\"}").json().get("id");
        assertThat(generate(project, internalForA(alice)).statusCode()).isEqualTo(201);
    }
}
