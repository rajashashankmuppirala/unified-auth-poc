package com.shashank.unifiedauth.tests.auth;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.APP_A_REDIRECT;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.challenge;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.query;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.verifier;
import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import com.shashank.unifiedauth.tests.support.TokenInspector;
import java.util.List;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T049: profile A claims and the user-permission limit on scopes (viewer vs user vs admin). */
@Tag("public")
class ExternalTokenProfileIT {

    static final String ALL = "openid profile project:read project:write project:admin report:read report:generate pat:manage identity:admin";

    private TokenInspector tokenFor(String user, String passwordEnv, String scope) throws Exception {
        OAuthTestClient c = new OAuthTestClient(); String v = verifier();
        String redirect = c.signInAndAuthorize(user, env(passwordEnv), "spa-app-a", APP_A_REDIRECT, scope, challenge(v), "S256");
        var res = c.redeem("spa-app-a", APP_A_REDIRECT, query(redirect).get("code"), v);
        assertThat(res.status()).isEqualTo(200);
        return TokenInspector.of((String) res.json().get("access_token")).verifiedWith(c.jwks());
    }

    @Test
    void anOrdinaryUserGetsProfileAWithoutAdministratorScopes() throws Exception {
        var t = tokenFor("alice", "USER_ALICE_PASSWORD", ALL);
        assertThat(t.claims().getSubject()).startsWith("usr_");
        assertThat(t.claims().getStringClaim("principal_type")).isEqualTo("user");
        assertThat(t.claims().getStringClaim("auth_method")).isEqualTo("interactive");
        assertThat(t.claims().getStringClaim("client_id")).isEqualTo("spa-app-a");
        assertThat(t.claims().getStringListClaim("roles")).containsExactly("USER");
        assertThat(t.claims().getStringListClaim("scope")).containsExactlyInAnyOrder("openid", "profile", "project:read", "project:write", "report:read", "report:generate", "pat:manage");
    }

    @Test
    void aViewerNeverGetsWriteOrGenerateScopes() throws Exception {
        var t = tokenFor("victor", "USER_VICTOR_PASSWORD", ALL);
        assertThat(t.claims().getStringListClaim("roles")).containsExactly("VIEWER");
        assertThat(t.claims().getStringListClaim("scope")).containsExactlyInAnyOrder("openid", "profile", "project:read", "report:read", "pat:manage");
    }

    @Test
    void anAdministratorGetsAdministratorScopesOnlyWithinTheClientRegistration() throws Exception {
        var t = tokenFor("carol", "USER_CAROL_PASSWORD", ALL);
        assertThat(t.claims().getStringListClaim("roles")).containsExactly("ADMIN");
        List<String> scopes = t.claims().getStringListClaim("scope");
        assertThat(scopes).contains("project:admin", "identity:admin").doesNotContain("report:admin");   // spa-app-a is not registered for report:admin
    }

    @Test
    void aScopeOutsideTheClientRegistrationIsRefusedExplicitly() throws Exception {
        OAuthTestClient c = new OAuthTestClient();
        String redirect = c.signInAndAuthorize("carol", env("USER_CAROL_PASSWORD"), "spa-app-a", APP_A_REDIRECT, "openid report:admin", challenge(verifier()), "S256");
        assertThat(query(redirect)).containsEntry("error", "invalid_scope").doesNotContainKey("code");
    }

    @Test
    void aDisabledUserCannotSignInAndTheFailureLooksLikeAWrongPassword() throws Exception {
        OAuthTestClient c = new OAuthTestClient();
        var disabled = c.login("dana", env("USER_DANA_PASSWORD"));
        var wrong = new OAuthTestClient().login("alice", "definitely-wrong");
        assertThat(disabled.location()).endsWith("/login?error").isEqualTo(wrong.location());
    }
}
