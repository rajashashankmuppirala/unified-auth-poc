package com.shashank.unifiedauth.tests.cache;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.GatewayMetrics;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * T173 (AC-044, AC-054, AC-061): the cache must never let one caller, credential, scope set or audience receive another's token, and answers must be IDENTICAL with the cache off. Data
 * assertions run in both settings; hit and miss accounting only when the stack runs with {@code UAGP_CACHE=true}.
 */
@Tag("public")
class TokenCacheIsolationIT {

    static final String SCOPES = "openid project:read project:write report:read report:generate pat:manage";
    final Gateway gw = new Gateway();

    private static String name() { return "iso-" + Long.toString(System.nanoTime(), 36); }

    @Test
    void identicalRequestsShareOneExchangeWhenTheCacheIsOnAndAlwaysGiveTheSameAnswer() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", SCOPES);
        double hits = GatewayMetrics.cacheEnabled() ? GatewayMetrics.cache("hit") : 0, misses = GatewayMetrics.cacheEnabled() ? GatewayMetrics.cache("miss") : 0, ex = GatewayMetrics.exchanges();
        String first = gw.get("/api/projects", alice).body();
        for (int i = 0; i < 4; i++) assertThat(gw.get("/api/projects", alice).body()).as("same answer every time").isEqualTo(first);
        if (GatewayMetrics.cacheEnabled()) {
            assertThat(GatewayMetrics.cache("miss") - misses).as("one miss").isEqualTo(1);
            assertThat(GatewayMetrics.cache("hit") - hits).as("four hits").isEqualTo(4);
            assertThat(GatewayMetrics.exchanges() - ex).as("one real exchange for five requests").isEqualTo(1);
        } else {
            assertThat(GatewayMetrics.exchanges() - ex).as("cache off: an exchange per request").isEqualTo(5);
        }
    }

    @Test
    void differentUsersNeverReceiveEachOthersData() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", SCOPES), bob = Gateway.userToken("bob", "USER_BOB_PASSWORD", SCOPES);
        String aliceProject = (String) gw.post("/api/projects", alice, "{\"name\":\"" + name() + "\",\"visibility\":\"PRIVATE\"}").json().get("name");
        String bobProject = (String) gw.post("/api/projects", bob, "{\"name\":\"" + name() + "\",\"visibility\":\"PRIVATE\"}").json().get("name");
        for (int round = 0; round < 3; round++) {               // interleave so a shared entry would show up
            String a = gw.get("/api/projects", alice).body(), b = gw.get("/api/projects", bob).body();
            assertThat(a).contains(aliceProject).doesNotContain(bobProject);
            assertThat(b).contains(bobProject).doesNotContain(aliceProject);
        }
    }

    @Test
    void twoPatsOfTheSameUserAreSeparateCredentialsWithTheirOwnLimits() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", SCOPES);
        String readOnly = (String) gw.post("/api/pats", alice, "{\"name\":\"" + name() + "\",\"scopes\":[\"project:read\"]}").json().get("token");
        String readWrite = (String) gw.post("/api/pats", alice, "{\"name\":\"" + name() + "\",\"scopes\":[\"project:read\",\"project:write\"]}").json().get("token");
        String body = "{\"name\":\"" + name() + "\",\"visibility\":\"PRIVATE\"}";
        for (int i = 0; i < 3; i++) {
            assertThat(gw.get("/api/projects", readOnly).status()).isEqualTo(200);
            assertThat(gw.post("/api/projects", readOnly, body).status()).as("the read-only PAT never becomes a writer by sharing a cache with its sibling").isEqualTo(403);
            assertThat(gw.post("/api/projects", readWrite, body).status()).isEqualTo(201);
        }
    }

    @Test
    void differentAudiencesAndScopeSetsAreDifferentEntries() throws Exception {
        String full = Gateway.userToken("alice", "USER_ALICE_PASSWORD", SCOPES);
        String narrow = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read report:read");
        double ex = GatewayMetrics.exchanges();
        assertThat(gw.get("/api/projects", full).status()).isEqualTo(200);          // service-a
        assertThat(gw.get("/api/reports", full).status()).isEqualTo(200);           // service-b
        assertThat(gw.get("/api/projects", narrow).status()).isEqualTo(200);        // other credential, other scopes
        assertThat(gw.post("/api/projects", narrow, "{\"name\":\"" + name() + "\",\"visibility\":\"PRIVATE\"}").status()).as("the narrow token cannot write").isEqualTo(403);
        assertThat(GatewayMetrics.exchanges() - ex).as("three distinct keys, three exchanges, with or without the cache").isEqualTo(3);
        assertThat(gw.get("/api/reports", full).body()).as("the service-b answer is a report list, not the service-a projects").doesNotContain("\"visibility\":\"PRIVATE\",\"status\"");
    }

    @Test
    void theCacheStatesItsModeInTheMetricsAndNothingMore() throws Exception {
        assumeTrue(GatewayMetrics.cacheEnabled(), "needs UAGP_CACHE=true");
        String body = GatewayMetrics.raw("/actuator/prometheus", true).body();
        assertThat(body).contains("uagp_gateway_token_cache_total{").contains("result=\"hit\"");
        assertThat(body).doesNotContain("usr_").doesNotContain("pat_").doesNotContain("eyJ").doesNotContain("alice");
    }
}
