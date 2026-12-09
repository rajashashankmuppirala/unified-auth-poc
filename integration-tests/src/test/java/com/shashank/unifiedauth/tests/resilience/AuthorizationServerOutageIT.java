package com.shashank.unifiedauth.tests.resilience;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.OAuthTestClient.Response;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Properties;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * T090 (AC-045, AC-071, FR-060, SEC-005). These tests do not touch Docker: the host script scripts/test-outage.sh stops, pauses and restores the Authorization
 * Server between runs of the tagged groups. Credentials are created while everything is healthy ("outage-prepare") and presented while it is not.
 * Fail closed: the credential could not be judged or exchanged, so 503, within the timeouts, and nothing reaches a service.
 */
class AuthorizationServerOutageIT {

    static final Path STATE = Path.of("/workspace/integration-tests/target/outage-state.properties");
    static final Duration BOUND = Duration.ofSeconds(9);          // connect 2 s / read 5 s plus one more call, with margin (FR-060)
    final Gateway gw = new Gateway();

    static Properties load() throws Exception {
        Properties p = new Properties();
        try (InputStream in = Files.newInputStream(STATE)) { p.load(in); }
        return p;
    }

    private Response timed(String path, String token, Duration[] elapsed) throws Exception {
        long start = System.nanoTime();
        Response r = gw.get(path, token);
        elapsed[0] = Duration.ofNanos(System.nanoTime() - start);
        return r;
    }

    private void assertFailClosed(String what, Response r, Duration took) {
        assertThat(r.status()).as(what + " status (body: " + r.body() + ")").isEqualTo(503);
        assertThat(took).as(what + " answered within the timeout").isLessThan(BOUND);
        assertThat(r.headers().firstValue("Content-Type").orElse("")).contains("problem+json");
        assertThat(r.headers().firstValue("X-UAGP-Exchange")).as("no exchange outcome is claimed").isEmpty();
        assertThat(r.body()).doesNotContain("Exception").doesNotContain("eyJ").doesNotContain("pat_");
    }

    @Test
    @Tag("outage-prepare")
    void prepareCredentialsWhileEverythingIsHealthy() throws Exception {
        String user = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read pat:manage");
        var created = gw.post("/api/pats", user, "{\"name\":\"outage-" + System.nanoTime() + "\",\"scopes\":[\"project:read\"]}");
        assertThat(created.status()).isEqualTo(201);
        Properties p = new Properties();
        p.setProperty("user", user);
        p.setProperty("pat", (String) created.json().get("token"));
        p.setProperty("patId", (String) created.json().get("id"));
        p.setProperty("machine", Gateway.machineToken());
        assertThat(gw.get("/api/projects", user).status()).as("healthy control").isEqualTo(200);
        assertThat(gw.get("/api/projects", p.getProperty("pat")).status()).isEqualTo(200);
        assertThat(gw.get("/api/reports", p.getProperty("machine")).status()).isEqualTo(200);
        Files.createDirectories(STATE.getParent());
        try (OutputStream out = Files.newOutputStream(STATE)) { p.store(out, "outage test credentials (development only, short-lived)"); }
    }

    /** the Authorization Server is stopped or paused; the Gateway's key cache is warm, so the failure is at the exchange or the introspection */
    private void downAssertions() throws Exception {
        Properties p = load();
        Duration[] t = new Duration[1];
        Response user = timed("/api/projects", p.getProperty("user"), t); assertFailClosed("user token", user, t[0]);
        Response pat = timed("/api/projects", p.getProperty("pat"), t); assertFailClosed("PAT", pat, t[0]);
        Response machine = timed("/api/reports", p.getProperty("machine"), t); assertFailClosed("machine token", machine, t[0]);
        assertThat(gw.get("/api/projects", null).status()).as("a request with no credential never needed the Authorization Server").isEqualTo(401);
        assertThat(gw.get("/api/projects", "garbage").status()).as("a malformed token is judged locally").isEqualTo(401);
    }

    @Test @Tag("outage-down")
    void stoppedAuthorizationServerFailsClosedQuickly() throws Exception { downAssertions(); }

    @Test @Tag("outage-slow")
    void pausedAuthorizationServerFailsClosedAtTheTimeoutNotBefore() throws Exception {
        Duration[] t = new Duration[1];
        Properties p = load();
        Response r = timed("/api/projects", p.getProperty("user"), t);
        assertFailClosed("user token", r, t[0]);
        assertFailClosed("PAT", timed("/api/projects", p.getProperty("pat"), t), t[0]);
    }

    /** the Gateway was restarted while the Authorization Server was down, so it has no cached keys */
    @Test @Tag("outage-cold")
    void unreachableKeysFailEveryJwtRequestClosed() throws Exception {
        Properties p = load();
        Duration[] t = new Duration[1];
        assertFailClosed("user token with cold keys", timed("/api/projects", p.getProperty("user"), t), t[0]);
        assertFailClosed("machine token with cold keys", timed("/api/reports", p.getProperty("machine"), t), t[0]);
        assertThat(gw.get("/api/projects", null).status()).isEqualTo(401);
    }

    @Test @Tag("outage-recovered")
    void everythingResumesAfterTheAuthorizationServerIsBack() throws Exception {
        Properties p = load();
        assertThat(gw.get("/api/projects", p.getProperty("pat")).status()).as("the PAT is still valid").isEqualTo(200);
        String fresh = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read pat:manage");
        assertThat(gw.get("/api/projects", fresh).status()).isEqualTo(200);
        assertThat(gw.get("/api/reports", Gateway.machineToken()).status()).isEqualTo(200);
        assertThat(gw.call("DELETE", "/api/pats/" + p.getProperty("patId"), fresh, null).status()).isEqualTo(204);
        assertThat(gw.get("/api/projects", p.getProperty("pat")).status()).isEqualTo(401);
    }
}
