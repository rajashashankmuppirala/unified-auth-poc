package com.shashank.unifiedauth.tests.delegation;

import static com.shashank.unifiedauth.tests.delegation.DelegationSupport.*;
import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Exchange;
import com.shashank.unifiedauth.tests.support.Gateway;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T146 (AC-020, AC-021): a token for one service is useless at the other, in both directions, with real tokens, and a Service A token that was never exchanged is refused by Service B. */
@Tag("cross")
class ServiceCrossAudienceIT {

    private void refused(java.net.http.HttpResponse<String> r) {
        assertThat(r.statusCode()).isEqualTo(401);
        assertThat(r.body()).doesNotContain("eyJ").doesNotContain("audience").doesNotContain("service-a").doesNotContain("Exception");
    }

    @Test
    void aServiceATokenIsRefusedByServiceBAndTheReverse() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        String forA = internalForA(alice);
        String forB = Exchange.internalToken(alice, "service-b", "report:read report:generate");
        assertThat(service("api-gateway.p12", "GET", "/service-a/api/projects", forA, null).statusCode()).as("control A").isEqualTo(200);
        assertThat(service("api-gateway.p12", "GET", "/service-b/api/reports", forB, null).statusCode()).as("control B").isEqualTo(200);
        refused(service("api-gateway.p12", "GET", "/service-b/api/reports", forA, null));
        refused(service("api-gateway.p12", "GET", "/service-a/api/projects", forB, null));
    }

    @Test
    void aTokenServiceAReceivedIsRefusedByServiceBEvenFromServiceAItself() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        String received = internalForA(alice);
        refused(service("service-a.p12", "GET", "/service-b/api/reports", received, null));
        refused(service("service-a.p12", "POST", "/service-b/api/reports/generate", received, "{\"title\":\"never exchanged\"}"));
        String exchanged = delegatedToken(received, "report:read");
        assertThat(service("service-a.p12", "GET", "/service-b/api/reports", exchanged, null).statusCode()).as("only after the exchange").isEqualTo(200);
    }

    @Test
    void aDelegatedTokenIsOnlyGoodForServiceBFromServiceA() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        String delegated = delegatedToken(internalForA(alice), "report:read");
        assertThat(service("service-a.p12", "GET", "/service-b/api/reports", delegated, null).statusCode()).isEqualTo(200);
        refused(service("service-a.p12", "GET", "/service-a/api/projects", delegated, null));
        assertThat(service("api-gateway.p12", "GET", "/service-b/api/reports", delegated, null).statusCode()).as("presented by another workload: the token names service-a (authenticated, not authorized)").isEqualTo(403);
        assertThat(service("service-b.p12", "GET", "/service-b/api/reports", delegated, null).statusCode()).as("service-b calling itself is not an allowed caller").isIn(401, 403);
        assertThat(service("intruder.p12", "GET", "/service-b/api/reports", delegated, null).statusCode()).as("a trusted but unauthorized workload").isIn(401, 403);
    }
}
