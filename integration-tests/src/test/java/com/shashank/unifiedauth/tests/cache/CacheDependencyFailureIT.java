package com.shashank.unifiedauth.tests.cache;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.GatewayMetrics;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Properties;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * T174 (SEC-005, AC-045): with the cache ON and WARM, the Authorization Server stopped, or accepting connections but never answering, still means "the credential could not be judged":
 * 503 within the timeouts, and the cached internal token is NOT served (the hit counter does not move). The host script scripts/test-cache-failures.sh stops, pauses and restores the
 * Authorization Server between the tagged groups; these tests only observe.
 */
class CacheDependencyFailureIT {

    static final Path STATE = Path.of("/workspace/integration-tests/target/cache-failure-state.properties");
    static final Duration BOUND = Duration.ofSeconds(9);
    final Gateway gw = new Gateway();

    private static Properties state() throws Exception {
        Properties p = new Properties();
        try (InputStream in = Files.newInputStream(STATE)) { p.load(in); }
        return p;
    }

    @Test @Tag("cache-prepare")
    void warmTheCacheWithAPatAndAnAccessToken() throws Exception {
        assumeTrue(GatewayMetrics.cacheEnabled(), "needs UAGP_CACHE=true");
        String access = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read pat:manage");
        var pat = gw.post("/api/pats", access, "{\"name\":\"cachefail-" + System.nanoTime() + "\",\"scopes\":[\"project:read\"]}");
        assertThat(pat.status()).isEqualTo(201);
        String patValue = (String) pat.json().get("token");
        double hitsBefore = GatewayMetrics.cache("hit");
        for (int i = 0; i < 3; i++) { assertThat(gw.get("/api/projects", access).status()).isEqualTo(200); assertThat(gw.get("/api/projects", patValue).status()).isEqualTo(200); }
        assertThat(GatewayMetrics.cache("hit") - hitsBefore).as("the cache really is warm").isGreaterThanOrEqualTo(4);
        Properties p = new Properties();
        p.setProperty("access", access);
        p.setProperty("pat", patValue);
        Files.createDirectories(STATE.getParent());
        try (OutputStream out = Files.newOutputStream(STATE)) { p.store(out, "short-lived test credentials; deleted with target/"); }
    }

    private void assertNothingServed(String path) throws Exception {
        Properties p = state();
        double hits = GatewayMetrics.cache("hit");
        for (String credential : new String[] {p.getProperty("access"), p.getProperty("pat")}) {
            long start = System.nanoTime();
            var r = gw.get(path, credential);
            assertThat(r.status()).as("the source cannot be confirmed: fail closed").isEqualTo(503);
            assertThat(r.body()).doesNotContain("\"id\"").doesNotContain("eyJ").doesNotContain("INTERNAL");
            assertThat(Duration.ofNanos(System.nanoTime() - start)).as("within the timeouts").isLessThan(BOUND);
        }
        assertThat(GatewayMetrics.cache("hit")).as("no cached token was served while the source could not be confirmed").isEqualTo(hits);
    }

    @Test @Tag("cache-down")
    void aStoppedAuthorizationServerMeansNoCachedTokenIsServed() throws Exception {
        assumeTrue(GatewayMetrics.cacheEnabled(), "needs UAGP_CACHE=true");
        assertNothingServed("/api/projects");
    }

    @Test @Tag("cache-slow")
    void anAuthorizationServerThatNeverAnswersMeansNoCachedTokenIsServed() throws Exception {
        assumeTrue(GatewayMetrics.cacheEnabled(), "needs UAGP_CACHE=true");
        assertNothingServed("/api/projects");
    }

    @Test @Tag("cache-recovered")
    void onceTheAuthorizationServerIsBackTheSameCredentialsWorkAgain() throws Exception {
        assumeTrue(GatewayMetrics.cacheEnabled(), "needs UAGP_CACHE=true");
        Properties p = state();
        assertThat(gw.get("/api/projects", p.getProperty("pat")).status()).isEqualTo(200);
    }
}
