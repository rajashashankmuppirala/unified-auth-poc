package com.shashank.unifiedauth.tests.cache;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * T173 (AC-044, AC-054, AC-073, AC-079): after a credential is revoked or its owner loses an account or permission, the VERY NEXT request is refused, with the cache on or off. A cached
 * token is only ever served to a source that was confirmed active, with the permissions it holds now, on that request.
 */
@Tag("public")
class CacheRevocationIT {

    static final String SCOPES = "openid project:read project:write report:read report:generate pat:manage";
    final Gateway gw = new Gateway();

    @Test
    void aRevokedPatIsRefusedOnTheNextRequestEvenAfterItWasCached() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", SCOPES);
        var pat = gw.post("/api/pats", alice, "{\"name\":\"rev-" + System.nanoTime() + "\",\"scopes\":[\"project:read\"]}");
        String token = (String) pat.json().get("token");
        for (int i = 0; i < 3; i++) assertThat(gw.get("/api/projects", token).status()).isEqualTo(200);      // warms the cache when it is on
        assertThat(gw.call("DELETE", "/api/pats/" + pat.json().get("id"), alice, null).status()).isEqualTo(204);
        var after = gw.get("/api/projects", token);
        assertThat(after.status()).as("revoked: refused at once").isEqualTo(401);
        assertThat(after.body()).doesNotContain("eyJ").doesNotContain("INTERNAL");
    }

    @Test
    void aRevokedAccessTokenIsRefusedOnTheNextRequest() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", SCOPES);
        for (int i = 0; i < 3; i++) assertThat(gw.get("/api/projects", alice).status()).isEqualTo(200);
        assertThat(new OAuthTestClient().post("/oauth2/revoke", Map.of("client_id", "spa-app-a", "token", alice, "token_type_hint", "access_token")).status()).isEqualTo(200);
        assertThat(gw.get("/api/projects", alice).status()).isEqualTo(401);
        assertThat(gw.get("/api/reports", alice).status()).isEqualTo(401);
    }

    @Test
    void aDisabledUserIsRefusedOnTheNextRequestAndWorksAgainWhenEnabled() throws Exception {
        String bob = Gateway.userToken("bob", "USER_BOB_PASSWORD", SCOPES);
        var bobPat = gw.post("/api/pats", bob, "{\"name\":\"dis-" + System.nanoTime() + "\",\"scopes\":[\"project:read\"]}");
        String pat = (String) bobPat.json().get("token");
        for (int i = 0; i < 3; i++) { assertThat(gw.get("/api/projects", bob).status()).isEqualTo(200); assertThat(gw.get("/api/projects", pat).status()).isEqualTo(200); }
        String admin = Gateway.userToken("carol", "USER_CAROL_PASSWORD", "openid identity:admin project:read");
        String id = Gateway.userId("bob");
        try {
            assertThat(gw.post("/api/admin/users/" + id + "/disable", admin, "{}").status()).isIn(200, 204);
            assertThat(gw.get("/api/projects", bob).status()).as("access token of a disabled user").isIn(401, 403);
            assertThat(gw.get("/api/projects", pat).status()).as("PAT of a disabled user").isEqualTo(401);
        } finally {
            gw.post("/api/admin/users/" + id + "/enable", admin, "{}");
        }
        assertThat(gw.get("/api/projects", pat).status()).as("enabled again").isEqualTo(200);
    }

    @Test
    void aPermissionTakenAwayIsHonouredByTheNextRequestNotAfterTheCacheExpires() throws Exception {
        String bob = Gateway.userToken("bob", "USER_BOB_PASSWORD", SCOPES);
        String body = "{\"name\":\"perm-" + System.nanoTime() + "\",\"visibility\":\"PRIVATE\"}";
        for (int i = 0; i < 3; i++) assertThat(gw.post("/api/projects", bob, body.replace("perm-", "perm" + i + "-")).status()).as("as a USER, writing works").isEqualTo(201);
        String admin = Gateway.userToken("carol", "USER_CAROL_PASSWORD", "openid identity:admin project:read");
        String id = Gateway.userId("bob");
        try {
            assertThat(gw.call("PUT", "/api/admin/users/" + id + "/roles", admin, "{\"roles\":[\"VIEWER\"]}").status()).isIn(200, 204);
            var write = gw.post("/api/projects", bob, body);
            assertThat(write.status()).as("the token still says project:write, but the user no longer may: refused on the very next request").isEqualTo(403);
            assertThat(gw.get("/api/projects", bob).status()).as("reading is still allowed").isEqualTo(200);
        } finally {
            gw.call("PUT", "/api/admin/users/" + id + "/roles", admin, "{\"roles\":[\"USER\"]}");
        }
        assertThat(gw.post("/api/projects", bob, body.replace("perm-", "restored-")).status()).as("restored").isEqualTo(201);
    }
}
