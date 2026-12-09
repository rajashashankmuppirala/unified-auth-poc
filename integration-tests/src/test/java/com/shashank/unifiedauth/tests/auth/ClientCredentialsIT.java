package com.shashank.unifiedauth.tests.auth;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.basic;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import com.shashank.unifiedauth.tests.support.TokenInspector;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T046: external client credentials and the refusals around it. */
@Tag("public")
class ClientCredentialsIT {

    final OAuthTestClient c = new OAuthTestClient();
    String automation() { return basic("external-automation-client", env("AUTOMATION_CLIENT_SECRET")); }

    @Test
    void successIssuesAMachineTokenWithProfileB() throws Exception {
        var res = c.token(Map.of("grant_type", "client_credentials", "scope", "report:read"), "Authorization", automation());
        assertThat(res.status()).isEqualTo(200);
        assertThat(res.json()).doesNotContainKey("refresh_token");
        var t = TokenInspector.of((String) res.json().get("access_token")).verifiedWith(c.jwks());
        assertThat(t.type()).isEqualTo("at+jwt");
        assertThat(t.claims().getSubject()).isEqualTo("external-automation-client");
        assertThat(t.claims().getStringClaim("principal_type")).isEqualTo("machine");
        assertThat(t.claims().getStringClaim("auth_method")).isEqualTo("client_credentials");
        assertThat(t.claims().getStringClaim("token_use")).isEqualTo("external");
        assertThat(t.claims().getAudience()).containsExactly("gateway-api");
        assertThat(t.claims().getStringListClaim("scope")).containsExactly("report:read");
        assertThat(t.claims().getClaim("roles")).isNull();
    }

    @Test
    void aScopeBeyondTheRegistrationIsRefused() throws Exception {
        var res = c.token(Map.of("grant_type", "client_credentials", "scope", "report:admin"), "Authorization", automation());
        assertThat(res.status()).isEqualTo(400);
        assertThat(res.body()).contains("invalid_scope").doesNotContain("access_token");
    }

    @Test
    void aWrongOrMissingSecretIsRefused() throws Exception {
        assertThat(c.token(Map.of("grant_type", "client_credentials"), "Authorization", basic("external-automation-client", "wrong")).status()).isEqualTo(401);
        assertThat(c.token(Map.of("grant_type", "client_credentials", "client_id", "external-automation-client")).status()).isEqualTo(401);
    }

    @Test
    void theExchangeGrantIsRefusedForAnExternalClient() throws Exception {
        var res = c.token(Map.of("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token", "x",
                "subject_token_type", "urn:ietf:params:oauth:token-type:access_token"), "Authorization", automation());
        assertThat(res.status()).isGreaterThanOrEqualTo(400);
        assertThat(res.body()).doesNotContain("\"access_token\"");
    }

    @Test
    void aClientThatIsNotRegisteredForTheGrantIsRefused() throws Exception {
        var res = c.token(Map.of("grant_type", "client_credentials"), "Authorization", basic("gateway-bff", env("BFF_CLIENT_SECRET")));
        assertThat(res.body()).contains("unauthorized_client").doesNotContain("access_token");
        assertThat(c.token(Map.of("grant_type", "client_credentials", "client_id", "spa-app-a")).body()).doesNotContain("access_token");
    }

    @Test
    void introspectionIsRefusedForAClientThatIsNotTheAuthorizedGateway() throws Exception {
        var token = c.token(Map.of("grant_type", "client_credentials", "scope", "report:read"), "Authorization", automation()).json().get("access_token").toString();
        var res = c.post("/oauth2/introspect", Map.of("token", token), "Authorization", automation());
        assertThat(res.status()).isGreaterThanOrEqualTo(400);
        assertThat(res.body()).contains("unauthorized_client").doesNotContain("\"active\"");
        assertThat(c.post("/oauth2/introspect", Map.of("token", token, "client_id", "spa-app-a")).status()).isEqualTo(401);
    }
}
