package com.shashank.unifiedauth.tests.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Gateway;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T088: JSON 401/403, a Bearer challenge, never a redirect or an HTML page. */
@Tag("public")
class GatewayErrorsIT {

    final Gateway gw = new Gateway();

    @Test
    void unauthenticatedCallsGetAJson401WithABearerChallenge() throws Exception {
        for (String path : new String[] {"/api/projects", "/api/reports", "/api/pats", "/api/demo/context", "/api/nothing"}) {
            var r = gw.get(path, null);
            assertThat(r.status()).as(path).isEqualTo(401);
            assertThat(r.headers().firstValue("WWW-Authenticate").orElse("")).startsWith("Bearer");
            assertThat(r.headers().firstValue("Location")).isEmpty();
            assertThat(r.headers().firstValue("Content-Type").orElse("")).contains("json");
            assertThat(r.body()).doesNotContain("<html").doesNotContain("Exception");
        }
    }

    @Test
    void malformedAndForeignCredentialsAreRefused() throws Exception {
        for (String bad : new String[] {"garbage", "a.b.c", "pat_0123456789abcdef_" + "A".repeat(43)}) {
            var r = gw.get("/api/projects", bad);
            assertThat(r.status()).as(bad).isEqualTo(401);
            assertThat(r.headers().firstValue("WWW-Authenticate").orElse("")).contains("invalid_token");
            assertThat(r.body()).doesNotContain(bad);
        }
        assertThat(gw.get("/api/projects?access_token=whatever", null).status()).isEqualTo(401);
    }

    @Test
    void unlistedPathsAndMethodsAreDeniedAndOtherPathsAre404() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read");
        assertThat(gw.get("/api/nothing", alice).status()).isEqualTo(403);
        assertThat(gw.get("/api/internal/reports/rebuild", alice).status()).isEqualTo(403);
        assertThat(gw.call("DELETE", "/api/projects/prj-alice-1", alice, null).status()).isEqualTo(403);
        assertThat(gw.get("/not-an-api-path.js", null).status()).as("a missing file is a plain 404").isEqualTo(404);
        var login = gw.get("/login", null);
        assertThat(login.status()).as("/login is the application's own client-side route (Phase 4), not a Gateway login").isEqualTo(200);
        assertThat(login.body()).doesNotContain("name=\"password\"").doesNotContain("_csrf");
        assertThat(login.headers().firstValue("set-cookie")).as("the Gateway sets no cookie and starts no session").isEmpty();
    }

    @Test
    void aMissingScopeIsAnInsufficientScope403() throws Exception {
        String openidOnly = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid");
        var r = gw.get("/api/projects", openidOnly);
        assertThat(r.status()).isEqualTo(403);
        assertThat(r.headers().firstValue("WWW-Authenticate").orElse("")).contains("insufficient_scope");
    }
}
