package com.shashank.unifiedauth.tests.auth;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.APP_A_REDIRECT;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.challenge;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.query;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.verifier;
import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import com.shashank.unifiedauth.tests.support.TokenInspector;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T045: real authorization-code + PKCE against the running Authorization Server. */
@Tag("public")
class PkceFlowIT {

    static final String SCOPE = "openid profile project:read report:read";

    private String codeFor(OAuthTestClient c, String verifier) throws Exception {
        String redirect = c.signInAndAuthorize("alice", env("USER_ALICE_PASSWORD"), "spa-app-a", APP_A_REDIRECT, SCOPE, challenge(verifier), "S256");
        assertThat(redirect).startsWith(APP_A_REDIRECT);
        String code = query(redirect).get("code");
        assertThat(code).isNotBlank();
        assertThat(query(redirect)).containsEntry("state", "st");
        return code;
    }

    @Test
    void successIssuesAVerifiableTokenAndNoRefreshTokenForAPublicClient() throws Exception {
        OAuthTestClient c = new OAuthTestClient(); String v = verifier();
        var res = c.redeem("spa-app-a", APP_A_REDIRECT, codeFor(c, v), v);
        assertThat(res.status()).isEqualTo(200);
        assertThat(res.json()).containsKeys("access_token", "id_token").doesNotContainKey("refresh_token");
        var at = TokenInspector.of((String) res.json().get("access_token")).verifiedWith(c.jwks());
        assertThat(at.type()).isEqualTo("at+jwt");
        assertThat(at.claims().getIssuer()).isEqualTo("https://auth.uagp.localhost:9444");
        assertThat(at.claims().getAudience()).containsExactly("gateway-api");
        TokenInspector.of((String) res.json().get("id_token")).verifiedWith(c.jwks());
    }

    @Test
    void aMissingVerifierYieldsNoToken() throws Exception {
        OAuthTestClient c = new OAuthTestClient(); String v = verifier();
        var res = c.redeem("spa-app-a", APP_A_REDIRECT, codeFor(c, v), null);
        assertThat(res.status()).isIn(400, 401);
        assertThat(res.body()).doesNotContain("access_token");
    }

    @Test
    void aWrongVerifierYieldsNoToken() throws Exception {
        OAuthTestClient c = new OAuthTestClient(); String v = verifier();
        var res = c.redeem("spa-app-a", APP_A_REDIRECT, codeFor(c, v), verifier());
        assertThat(res.status()).isIn(400, 401);
        assertThat(res.body()).doesNotContain("access_token");
        assertThat(c.redeem("spa-app-a", APP_A_REDIRECT, "x", v).body()).doesNotContain("access_token");
    }

    @Test
    void aCodeCannotBeUsedTwice() throws Exception {
        OAuthTestClient c = new OAuthTestClient(); String v = verifier(); String code = codeFor(c, v);
        assertThat(c.redeem("spa-app-a", APP_A_REDIRECT, code, v).status()).isEqualTo(200);
        var again = c.redeem("spa-app-a", APP_A_REDIRECT, code, v);
        assertThat(again.status()).isIn(400, 401);
        assertThat(again.body()).doesNotContain("access_token");
    }

    @Test
    void thePlainMethodAndAMissingChallengeAreRefused() throws Exception {
        OAuthTestClient c = new OAuthTestClient();
        String plain = c.signInAndAuthorize("alice", env("USER_ALICE_PASSWORD"), "spa-app-a", APP_A_REDIRECT, "openid", "plainchallenge", "plain");
        assertThat(query(plain)).containsEntry("error", "invalid_request").doesNotContainKey("code");
        String none = c.get("/oauth2/authorize?response_type=code&client_id=spa-app-a&redirect_uri=" + java.net.URLEncoder.encode(APP_A_REDIRECT, "UTF-8") + "&scope=openid&state=st").location();
        assertThat(none).startsWith(APP_A_REDIRECT).contains("error=invalid_request").doesNotContain("code=");
    }

    @Test
    void anUnregisteredOrAlteredRedirectIsNeverFollowedAndNoCodeIsIssued() throws Exception {
        OAuthTestClient c = new OAuthTestClient();
        c.login("alice", env("USER_ALICE_PASSWORD"));
        for (String bad : new String[] {"https://evil.example/cb", APP_A_REDIRECT + "/", APP_A_REDIRECT + "?x=1", "https://app-b.uagp.localhost:9444/callback",
                "http://app-a.uagp.localhost:8443/callback", "https://app-a.uagp.localhost:9444/callback/../x"}) {
            var r = c.authorize("spa-app-a", bad, "openid", challenge(verifier()), "S256");
            assertThat(r.location()).as("redirect for %s", bad).satisfiesAnyOf(l -> assertThat(l).isNull(), l -> assertThat(l).doesNotContain("code=").doesNotStartWith(bad));
            assertThat(r.body()).doesNotContain("code=");
        }
    }

    @Test
    void aWrongClientOrUnknownClientCannotRedeemTheCode() throws Exception {
        OAuthTestClient c = new OAuthTestClient(); String v = verifier(); String code = codeFor(c, v);
        assertThat(c.redeem("spa-app-b", APP_A_REDIRECT, code, v).body()).doesNotContain("access_token");
        assertThat(c.redeem("no-such-client", APP_A_REDIRECT, code, v).body()).doesNotContain("access_token");
        assertThat(c.redeem("spa-app-a", "https://app-b.uagp.localhost:9444/callback", code, v).body()).as("redirect_uri must match the authorization request").doesNotContain("access_token");
    }
}
