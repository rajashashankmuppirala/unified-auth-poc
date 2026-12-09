package com.shashank.unifiedauth.tests.observability;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.GatewayMetrics;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T171 (FR-050): the management surface on the real Gateway: liveness open, metrics restricted, nothing else exposed, and no identifier in the data. */
@Tag("public")
class ManagementEndpointsIT {

    @Test
    void onlyLivenessIsAnonymousAndMetricsNeedTheOperationsCredential() throws Exception {
        assertThat(GatewayMetrics.raw("/actuator/health", false).statusCode()).isEqualTo(200);
        assertThat(GatewayMetrics.raw("/actuator/health", false).body()).doesNotContain("diskSpace").doesNotContain("components");
        for (String path : new String[] {"/actuator/metrics", "/actuator/prometheus", "/actuator/metrics/uagp.gateway.exchange"}) {
            assertThat(GatewayMetrics.raw(path, false).statusCode()).as(path).isEqualTo(401);
            assertThat(GatewayMetrics.raw(path, true).statusCode()).as(path).isIn(200, 404);
        }
        assertThat(GatewayMetrics.raw("/actuator/prometheus", true).statusCode()).isEqualTo(200);
    }

    @Test
    void noOtherEndpointExistsAndMetricsRevealNoPersonOrCredential() throws Exception {
        for (String e : new String[] {"env", "beans", "heapdump", "threaddump", "loggers", "configprops", "mappings", "sessions", "shutdown"}) assertThat(GatewayMetrics.raw("/actuator/" + e, true).statusCode()).as(e).isIn(403, 404);
        new Gateway().get("/api/projects", Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read"));          // some traffic
        String all = GatewayMetrics.raw("/actuator/prometheus", true).body();
        assertThat(all).contains("uagp_gateway_exchange_seconds_count").doesNotContain("usr_").doesNotContain("pat_").doesNotContain("eyJ").doesNotContain("alice").doesNotContainPattern("[Bb]earer [A-Za-z0-9._~+/=-]{8,}");
    }

    @Test
    void theManagementPortIsNotAnExtraDoor() throws Exception {
        // there is no separate management port: the same connector serves it, behind the credential
        var r = java.net.http.HttpClient.newHttpClient();
        assertThat(java.util.Objects.requireNonNull(System.getenv("MANAGEMENT_PASSWORD"))).isNotBlank();
        try {
            r.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create("http://api-gateway:8081/actuator/health")).timeout(java.time.Duration.ofSeconds(3)).build(), java.net.http.HttpResponse.BodyHandlers.ofString());
            throw new AssertionError("something answers on 8081");
        } catch (java.io.IOException expected) {
            assertThat(expected).isNotNull();
        }
    }
}
