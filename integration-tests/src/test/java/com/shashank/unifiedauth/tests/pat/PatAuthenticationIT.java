package com.shashank.unifiedauth.tests.pat;

import static com.shashank.unifiedauth.tests.pat.PatSupport.GW;
import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Gateway;
import java.time.Instant;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T109: your steps 6 to 10 against the running stack. */
@Tag("public")
class PatAuthenticationIT {

    @Test
    void createUseCompareAndRevokeARestrictedPat() throws Exception {
        String alice = PatSupport.alice();
        // 6. a restricted PAT from an interactive human context
        String[] pat = PatSupport.create(alice, PatSupport.unique("lifecycle"), "[\"project:read\",\"report:read\"]", null);
        assertThat(pat[0]).matches("^pat_[0-9a-f]{16}_[A-Za-z0-9_-]{43}$");
        // the token is shown once: listing never contains it
        var list = GW.get("/api/pats", alice);
        assertThat(list.status()).isEqualTo(200);
        assertThat(list.body()).contains(pat[1]).doesNotContain(pat[0]).doesNotContain(pat[0].substring(21)).doesNotContain("hash");
        // 7 and 8. the same API through the PAT gives the same outcome and the same downstream identity
        for (String path : new String[] {"/api/projects", "/api/projects/prj-alice-1", "/api/projects/prj-alice-2", "/api/reports", "/api/reports/rpt-alice-1"}) {
            var viaOauth = GW.get(path, alice);
            var viaPat = GW.get(path, pat[0]);
            assertThat(viaPat.status()).as(path).isEqualTo(viaOauth.status());
            assertThat(viaPat.body()).as(path).isEqualTo(viaOauth.body());
        }
        var ctx = GW.get("/api/demo/context", pat[0]);
        assertThat(ctx.status()).isEqualTo(200);
        assertThat(ctx.json().get("principalId")).isEqualTo("usr_00000000-0000-0000-0000-000000000001");
        assertThat(ctx.json().get("mechanism")).isEqualTo("pat");
        assertThat(ctx.json().get("audience")).isEqualTo("service-a");
        assertThat(ctx.json().get("scopes").toString()).contains("project:read").doesNotContain("project:write");
        assertThat(ctx.body()).doesNotContain(pat[0]).doesNotContain("pat_");
        // authorization is the PAT's own scopes: it cannot write even though alice can
        assertThat(GW.post("/api/projects", pat[0], "{\"name\":\"via pat\"}").status()).isEqualTo(403);
        assertThat(GW.post("/api/projects", alice, "{\"name\":\"via oauth\"}").status()).isEqualTo(201);
        // 9. revoke
        assertThat(GW.call("DELETE", "/api/pats/" + pat[1], alice, null).status()).isEqualTo(204);
        // 10. new authentication attempts fail on the very next request
        var after = GW.get("/api/projects", pat[0]);
        assertThat(after.status()).isEqualTo(401);
        assertThat(after.headers().firstValue("WWW-Authenticate").orElse("")).contains("invalid_token");
        assertThat(GW.get("/api/demo/context", pat[0]).status()).isEqualTo(401);
        assertThat(GW.get("/api/pats", alice).body()).contains("\"status\":\"REVOKED\"");
    }

    @Test
    void unknownAlteredAndMalformedPatsAreIndistinguishable() throws Exception {
        String alice = PatSupport.alice();
        String[] pat = PatSupport.create(alice, PatSupport.unique("distinct"), "[\"project:read\"]", null);
        String altered = pat[0].substring(0, pat[0].length() - 1) + (pat[0].endsWith("A") ? "B" : "A");
        var a = GW.get("/api/projects", altered);
        var b = GW.get("/api/projects", "pat_0123456789abcdef_" + "A".repeat(43));
        var c = GW.get("/api/projects", "pat_garbage");
        for (var r : new Object[] {a, b, c}) assertThat(((com.shashank.unifiedauth.tests.support.OAuthTestClient.Response) r).status()).isEqualTo(401);
        assertThat(a.body().replaceAll("\"[^\"]*requestId[^,}]*", "")).isEqualTo(b.body().replaceAll("\"[^\"]*requestId[^,}]*", ""));
        assertThat(a.headers().firstValue("WWW-Authenticate")).isEqualTo(b.headers().firstValue("WWW-Authenticate"));
        assertThat(a.body()).doesNotContain(pat[0]);
        GW.call("DELETE", "/api/pats/" + pat[1], alice, null);
    }

    @Test
    void anExpiredPatIsRefused() throws Exception {
        String alice = PatSupport.alice();
        String[] pat = PatSupport.create(alice, PatSupport.unique("short"), "[\"project:read\"]", Instant.now().plusSeconds(3).toString());
        assertThat(GW.get("/api/projects", pat[0]).status()).isEqualTo(200);
        Thread.sleep(4000);
        assertThat(GW.get("/api/projects", pat[0]).status()).isEqualTo(401);
        GW.call("DELETE", "/api/pats/" + pat[1], alice, null);
    }

    @Test
    void aPatOfADisabledOwnerStopsAtOnceAndWorksAgainWhenEnabled() throws Exception {
        String bob = Gateway.userToken("bob", "USER_BOB_PASSWORD", PatSupport.ALICE_SCOPES);
        String[] pat = PatSupport.create(bob, PatSupport.unique("owner"), "[\"project:read\"]", null);
        String carol = Gateway.userToken("carol", "USER_CAROL_PASSWORD", "openid pat:manage identity:admin");
        String bobId = "usr_00000000-0000-0000-0000-000000000002";
        try {
            assertThat(GW.get("/api/projects", pat[0]).status()).isEqualTo(200);
            assertThat(GW.post("/api/admin/users/" + bobId + "/disable", carol, null).status()).isEqualTo(204);
            assertThat(GW.get("/api/projects", pat[0]).status()).isEqualTo(401);
        } finally {
            GW.post("/api/admin/users/" + bobId + "/enable", carol, null);
        }
        assertThat(GW.get("/api/projects", pat[0]).status()).isEqualTo(200);
        GW.call("DELETE", "/api/pats/" + pat[1], bob, null);
    }
}
