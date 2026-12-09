package com.shashank.unifiedauth.tests.exchange;

import static com.shashank.unifiedauth.tests.support.Exchange.as;
import static com.shashank.unifiedauth.tests.support.Exchange.error;
import static com.shashank.unifiedauth.tests.support.Exchange.exchange;
import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Exchange;
import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import com.shashank.unifiedauth.tests.support.TokenInspector;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T083 (flow 3 and the exchange negatives) from the backend network, over real mutual TLS, with real tokens. */
@Tag("private")
class ExchangePolicyIT {

    final OAuthTestClient gatewayClient = as("api-gateway.p12");

    @Test
    void theGatewayExchangesAUserTokenForAServiceATokenAndItIsSignedByTheIssuer() throws Exception {
        String external = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read report:read");
        var r = exchange(gatewayClient, "api-gateway", external, "service-a", "project:read report:read");
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        assertThat(r.json()).doesNotContainKey("refresh_token").containsEntry("issued_token_type", Exchange.AT);
        var t = TokenInspector.of((String) r.json().get("access_token")).verifiedWith(gatewayClient.jwks());
        var c = t.claims();
        assertThat(t.type()).isEqualTo("at+jwt");
        assertThat(c.getIssuer()).isEqualTo("https://auth.uagp.test:9000");
        assertThat(c.getAudience()).containsExactly("service-a");
        assertThat(c.getSubject()).isEqualTo("usr_00000000-0000-0000-0000-000000000001");
        assertThat(c.getStringClaim("client_id")).isEqualTo("api-gateway");
        assertThat(c.getStringClaim("token_use")).isEqualTo("internal");
        assertThat(c.getJSONObjectClaim("act")).containsEntry("sub", "api-gateway");
        assertThat(c.getStringListClaim("scope")).containsExactlyInAnyOrder("project:read", "report:read");
        assertThat(c.getExpirationTime().getTime() - c.getIssueTime().getTime()).isLessThanOrEqualTo(120_000L);
    }

    @Test
    void anExternalClientCannotObtainAnInternalProfileEvenOnThePrivateListener() throws Exception {
        Map<String, String> f = new LinkedHashMap<>(); f.put("grant_type", "client_credentials"); f.put("scope", "report:read");
        var r = gatewayClient.post(Exchange.PRIVATE + "/oauth2/token", f, "Authorization", OAuthTestClient.basic("external-automation-client", OAuthTestClient.env("AUTOMATION_CLIENT_SECRET")));
        assertThat(r.status()).isEqualTo(200);
        var c = TokenInspector.of((String) r.json().get("access_token")).claims();
        assertThat(c.getAudience()).containsExactly("gateway-api");
        assertThat(c.getStringClaim("token_use")).isEqualTo("external");
    }

    @Test
    void clientsThatAreNotTheGatewayAreRefused() throws Exception {
        String external = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read");
        assertThat(error(exchange(as("service-a.p12"), "service-a", external, "service-b", "report:read"))).as("service-a may only delegate a Gateway-obtained INTERNAL token (Phase 5); an external token is not a subject for it").isEqualTo("invalid_target");
        assertThat(error(exchange(as("service-b.p12"), "service-b", external, "service-a", "project:read"))).as("service-b has no exchange grant").isEqualTo("unauthorized_client");
        assertThat(exchange(as("intruder.p12"), "api-gateway", external, "service-a", "project:read").status()).as("a trusted but unregistered certificate cannot claim api-gateway").isEqualTo(401);
        assertThat(exchange(as("service-b.p12"), "api-gateway", external, "service-a", "project:read").status()).as("service-b's certificate cannot act as api-gateway").isEqualTo(401);
    }

    @Test
    void audienceAndScopeEscalationAreRefusedInFull() throws Exception {
        String user = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read pat:manage");
        assertThat(error(exchange(gatewayClient, "api-gateway", user, "service-a", "project:read project:admin"))).isEqualTo("invalid_scope");
        assertThat(error(exchange(gatewayClient, "api-gateway", user, "service-a", "project:write"))).as("a scope the token does not carry").isEqualTo("invalid_scope");
        assertThat(error(exchange(gatewayClient, "api-gateway", user, "service-b", "project:read"))).as("a scope of another audience").isEqualTo("invalid_scope");
        assertThat(error(exchange(gatewayClient, "api-gateway", user, "gateway-api", "project:read"))).isEqualTo("invalid_target");
        assertThat(error(exchange(gatewayClient, "api-gateway", user, "service-c", "project:read"))).isEqualTo("invalid_target");
        assertThat(error(exchange(gatewayClient, "api-gateway", user, "service-a", null))).isEqualTo("invalid_scope");
        String viewer = Gateway.userToken("victor", "USER_VICTOR_PASSWORD", "openid project:read project:write report:generate");
        assertThat(error(exchange(gatewayClient, "api-gateway", viewer, "service-a", "project:write"))).as("a viewer never holds write scopes").isEqualTo("invalid_scope");
    }

    @Test
    void aMachineReachesServiceBOnlyWithItsOwnScope() throws Exception {
        String machine = Gateway.machineToken();
        var ok = exchange(gatewayClient, "api-gateway", machine, "service-b", "report:read");
        assertThat(ok.status()).isEqualTo(200);
        var c = TokenInspector.of((String) ok.json().get("access_token")).claims();
        assertThat(c.getStringClaim("principal_type")).isEqualTo("machine");
        assertThat(c.getClaim("roles")).isNull();
        assertThat(error(exchange(gatewayClient, "api-gateway", machine, "service-a", "project:read"))).isEqualTo("invalid_scope");
        assertThat(error(exchange(gatewayClient, "api-gateway", machine, "identity-api", "pat:manage"))).isEqualTo("invalid_target");
    }

    @Test
    void subjectsThatAreNotExternalAccessTokensAreRefused() throws Exception {
        String user = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read");
        String internal = Exchange.internalToken(user, "service-a", "project:read");
        assertThat(error(exchange(gatewayClient, "api-gateway", internal, "service-a", "project:read"))).as("an internal token as subject").isEqualTo("invalid_request");
        assertThat(error(exchange(gatewayClient, "api-gateway", "garbage", "service-a", "project:read"))).isEqualTo("invalid_request");
        String tampered = user.substring(0, user.length() - 4) + (user.endsWith("AAAA") ? "BBBB" : "AAAA");
        assertThat(error(exchange(gatewayClient, "api-gateway", tampered, "service-a", "project:read"))).isEqualTo("invalid_request");
    }

    @Test
    void malformedRequestsAreInvalidRequests() throws Exception {
        String user = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read");
        for (String extra : new String[] {"resource=https://evil.example", "actor_token=x", "audience=service-b"}) {
            Map<String, String> f = new LinkedHashMap<>();
            f.put("grant_type", Exchange.GRANT); f.put("client_id", "api-gateway"); f.put("subject_token", user); f.put("subject_token_type", Exchange.AT); f.put("audience", "service-a"); f.put("scope", "project:read");
            String[] kv = extra.split("=", 2);
            if (kv[0].equals("audience")) { var r = gatewayClient.post(Exchange.PRIVATE + "/oauth2/token", f.entrySet().stream().collect(java.util.stream.Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue)));
                assertThat(r.status()).isEqualTo(200); continue; }   // a single audience is fine; two audiences are covered by the unit tests
            f.put(kv[0], kv[1]);
            assertThat(error(gatewayClient.post(Exchange.PRIVATE + "/oauth2/token", f))).as(extra).isEqualTo("invalid_request");
        }
    }

    @Test
    void serviceAGetsAMachineTokenForServiceBAndServiceBGetsNothing() throws Exception {
        Map<String, String> f = new LinkedHashMap<>(); f.put("grant_type", "client_credentials"); f.put("client_id", "service-a"); f.put("scope", "report:system");
        var ok = as("service-a.p12").post(Exchange.PRIVATE + "/oauth2/token", f);
        assertThat(ok.status()).as(ok.body()).isEqualTo(200);
        var c = TokenInspector.of((String) ok.json().get("access_token")).claims();
        assertThat(c.getAudience()).containsExactly("service-b");
        assertThat(c.getStringClaim("token_use")).isEqualTo("internal");
        assertThat(c.getClaim("act")).isNull();
        Map<String, String> b = new LinkedHashMap<>(); b.put("grant_type", "client_credentials"); b.put("client_id", "service-b");
        assertThat(error(as("service-b.p12").post(Exchange.PRIVATE + "/oauth2/token", b))).isEqualTo("unauthorized_client");
        f.put("scope", "report:read");
        assertThat(error(as("service-a.p12").post(Exchange.PRIVATE + "/oauth2/token", f))).isEqualTo("invalid_scope");
    }
}
