package com.shashank.unifiedauth.tests.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Gateway;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T086: nothing the caller adds changes the identity, audience, scope or destination the service sees. */
@Tag("public")
class HeaderSanitizationIT {

    final Gateway gw = new Gateway();

    @Test
    void spoofedIdentityHeadersAndParametersHaveNoEffect() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read");
        var r = gw.get("/api/demo/context?audience=service-b&scope=project:admin&resource=https://evil.example&user=usr_00000000-0000-0000-0000-000000000002", alice,
                "X-User-Id", "usr_00000000-0000-0000-0000-000000000002", "X-Principal", "carol", "X-Auth-User", "carol", "X-Scope", "project:admin", "X-Audience", "service-b",
                "X-Forwarded-For", "6.6.6.6", "Forwarded", "for=6.6.6.6", "X-Client-Cert", "MIIB-spoof", "X-Request-ID", "spoofcheck-1234567");
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        var json = r.json();
        assertThat(json.get("principalId")).isEqualTo("usr_00000000-0000-0000-0000-000000000001");
        assertThat(json.get("audience")).isEqualTo("service-a");
        assertThat(json.get("scopes").toString()).contains("project:read").doesNotContain("project:admin");
        assertThat(json.get("requestId")).isEqualTo("spoofcheck-1234567");
        assertThat(r.body()).doesNotContain("carol");
    }

    @Test
    void aCallerAuthorizationForAnotherUserCannotBeSmuggledViaAnotherHeaderName() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read");
        String bob = Gateway.userToken("bob", "USER_BOB_PASSWORD", "openid project:read");
        var r = gw.get("/api/demo/context", alice, "X-Authorization", "Bearer " + bob, "Proxy-Authorization", "Bearer " + bob, "Cookie", "session=" + bob);
        assertThat(r.json().get("principalId")).isEqualTo("usr_00000000-0000-0000-0000-000000000001");
        assertThat(r.headers().firstValue("Set-Cookie")).isEmpty();
    }
}
