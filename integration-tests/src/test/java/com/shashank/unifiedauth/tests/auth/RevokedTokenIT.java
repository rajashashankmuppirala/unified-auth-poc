package com.shashank.unifiedauth.tests.auth;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import com.shashank.unifiedauth.tests.support.TokenInspector;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T134 (FR-062): after a revocation the very next Gateway request with that access token is a 401, with no dependence on the token's expiry. */
@Tag("public")
class RevokedTokenIT {

    static final Gateway GW = new Gateway();
    static final String SCOPE = "openid project:read report:read";

    private static Map<String, String> revokeForm(String client, String token) { return Map.of("client_id", client, "token", token, "token_type_hint", "access_token"); }

    @Test
    void aRevokedAccessTokenIsRefusedAtOnceAlthoughItHasNotExpired() throws Exception {
        String token = Gateway.userToken("alice", "USER_ALICE_PASSWORD", SCOPE);
        long expiry = TokenInspector.of(token).claims().getExpirationTime().toInstant().getEpochSecond();
        assertThat(expiry - Instant.now().getEpochSecond()).as("plenty of lifetime left: the refusal cannot be expiry").isGreaterThan(60);
        assertThat(GW.get("/api/projects", token).status()).isEqualTo(200);

        var revoked = new OAuthTestClient().post("/oauth2/revoke", revokeForm("spa-app-a", token));
        assertThat(revoked.status()).as("a public client may revoke its own token with only its client id").isEqualTo(200);

        var after = GW.get("/api/projects", token);
        assertThat(after.status()).isEqualTo(401);
        assertThat(after.body()).doesNotContain("revoked").doesNotContain("eyJ");       // the reason is not given to the caller
        assertThat(GW.get("/api/reports", token).status()).as("on every route").isEqualTo(401);
    }

    @Test
    void anotherApplicationCannotRevokeATokenItWasNotIssued() throws Exception {
        String token = Gateway.userToken("alice", "USER_ALICE_PASSWORD", SCOPE);
        new OAuthTestClient().post("/oauth2/revoke", revokeForm("spa-app-b", token));
        assertThat(GW.get("/api/projects", token).status()).as("still valid: it belongs to spa-app-a").isEqualTo(200);
        new OAuthTestClient().post("/oauth2/revoke", revokeForm("spa-app-a", token));
        assertThat(GW.get("/api/projects", token).status()).isEqualTo(401);
    }

    @Test
    void revokingOneTokenLeavesTheUsersOtherTokensAndPersonalAccessTokensWorking() throws Exception {
        String first = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read project:write pat:manage report:read");
        String second = Gateway.userToken("alice", "USER_ALICE_PASSWORD", SCOPE);
        var created = GW.post("/api/pats", first, "{\"name\":\"rev-" + Long.toString(System.nanoTime(), 36) + "\",\"scopes\":[\"project:read\"]}");
        assertThat(created.status()).isEqualTo(201);
        String pat = (String) created.json().get("token");

        new OAuthTestClient().post("/oauth2/revoke", revokeForm("spa-app-a", first));

        assertThat(GW.get("/api/projects", first).status()).isEqualTo(401);
        assertThat(GW.get("/api/projects", second).status()).as("the user's other token").isEqualTo(200);
        assertThat(GW.get("/api/projects", pat).status()).as("a PAT is a separate credential").isEqualTo(200);
    }

    @Test
    void revokingATokenTwiceOrAGarbageTokenIsHarmless() throws Exception {
        String token = Gateway.userToken("alice", "USER_ALICE_PASSWORD", SCOPE);
        var c = new OAuthTestClient();
        assertThat(c.post("/oauth2/revoke", revokeForm("spa-app-a", token)).status()).isEqualTo(200);
        assertThat(c.post("/oauth2/revoke", revokeForm("spa-app-a", token)).status()).as("RFC 7009: revoking again is not an error").isEqualTo(200);
        assertThat(c.post("/oauth2/revoke", revokeForm("spa-app-a", "not-a-token")).status()).isEqualTo(200);
        assertThat(c.post("/oauth2/revoke", revokeForm("no-such-client", token)).status()).isIn(400, 401);
        assertThat(env("USER_ALICE_PASSWORD")).isNotBlank();
    }
}
