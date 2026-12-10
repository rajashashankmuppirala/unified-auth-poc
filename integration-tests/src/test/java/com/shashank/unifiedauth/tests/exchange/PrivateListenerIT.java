package com.shashank.unifiedauth.tests.exchange;

import static com.shashank.unifiedauth.tests.support.Exchange.as;
import static com.shashank.unifiedauth.tests.support.Exchange.error;
import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Exchange;
import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T052, T058, T091 (AC-065): which listener serves what, and who may introspect. */
@Tag("private")
class PrivateListenerIT {

    @Test
    void thePrivateTokenEndpointRequiresAValidWorkloadSecret() throws Exception {
        var form = Map.of("grant_type", "client_credentials", "client_id", "service-a");
        assertThat(new OAuthTestClient().post(Exchange.PRIVATE + "/oauth2/token", form).status()).isEqualTo(401);
        assertThat(new OAuthTestClient().post(Exchange.PRIVATE + "/oauth2/token", form,
                "Authorization", OAuthTestClient.basic("service-a", "wrong-secret")).status()).isEqualTo(401);
    }

    @Test
    void thePublicListenerRefusesExchangeAndIntrospection() throws Exception {
        String external = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read");
        Map<String, String> f = new LinkedHashMap<>();
        f.put("grant_type", Exchange.GRANT); f.put("client_id", "api-gateway"); f.put("subject_token", external); f.put("subject_token_type", Exchange.AT); f.put("audience", "service-a"); f.put("scope", "project:read");
        var viaPublic = new OAuthTestClient().post(OAuthTestClient.BASE + "/oauth2/token", f, "Authorization",
                OAuthTestClient.basic("api-gateway", OAuthTestClient.env("GATEWAY_EXCHANGE_SECRET")));
        assertThat(viaPublic.status()).isGreaterThanOrEqualTo(400);
        assertThat(viaPublic.body()).doesNotContain("access_token");
        var introspect = new OAuthTestClient().post("/oauth2/introspect", Map.of("token", external), "Authorization", OAuthTestClient.basic("gateway-bff", OAuthTestClient.env("BFF_CLIENT_SECRET")));
        assertThat(introspect.status()).isGreaterThanOrEqualTo(400);
        assertThat(introspect.body()).doesNotContain("\"active\"");
    }

    @Test
    void onlyTheGatewayMayIntrospectAndOnlyOnThePrivateListener() throws Exception {
        String external = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read");
        var ok = as("api-gateway").post(Exchange.PRIVATE + "/oauth2/introspect", Map.of("token", external, "client_id", "api-gateway"));
        assertThat(ok.status()).as(ok.body()).isEqualTo(200);
        assertThat(ok.json()).containsEntry("active", true).containsEntry("client_id", "spa-app-a");
        assertThat(error(as("service-a").post(Exchange.PRIVATE + "/oauth2/introspect", Map.of("token", external, "client_id", "service-a")))).isEqualTo("unauthorized_client");
        assertThat(as("api-gateway").post(Exchange.PRIVATE + "/oauth2/introspect", Map.of("token", "garbage", "client_id", "api-gateway")).json()).containsEntry("active", false);
    }

    @Test
    void eachListenerServesOnlyItsOwnSurface() throws Exception {
        assertThat(as("api-gateway").get(Exchange.PRIVATE + "/login").status()).as("no login on the private listener").isEqualTo(404);
        assertThat(as("api-gateway").get(Exchange.PRIVATE + "/oauth2/authorize?response_type=code&client_id=spa-app-a").status()).isEqualTo(404);
        assertThat(new OAuthTestClient().get("/api/pats").status()).as("no identity API on the public listener").isEqualTo(404);
        var discovery = new OAuthTestClient().get("/.well-known/openid-configuration").json();
        assertThat(discovery.get("issuer")).isEqualTo("https://auth.uagp.localhost:9444");
        assertThat(discovery).doesNotContainKey("mtls_endpoint_aliases");
    }
}
