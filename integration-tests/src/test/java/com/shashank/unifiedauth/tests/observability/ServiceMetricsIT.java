package com.shashank.unifiedauth.tests.observability;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.tests.support.Exchange;
import com.shashank.unifiedauth.tests.support.Gateway;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T171 (spike 4): Service A's metrics live on the mutual-TLS business connector only, need a valid token, never appear at the Gateway, and reveal no identifier. */
@Tag("cross")
class ServiceMetricsIT {

    static final String METER = "https://tomcat.uagp.internal:8443/service-a/actuator/metrics/uagp.service.calls";

    private HttpResponse<String> get(String url, String p12, String token) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).GET();
        if (token != null) b.header("Authorization", "Bearer " + token);
        return Exchange.tomcatClient(p12).send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void delegationCountsAppearForAWorkloadWithATokenAndNothingElseDoes() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read project:write report:read report:generate");
        String project = (String) new Gateway().post("/api/projects", alice, "{\"name\":\"m-" + System.nanoTime() + "\",\"visibility\":\"PRIVATE\"}").json().get("id");
        assertThat(new Gateway().post("/api/projects/" + project + "/generate-report", alice, null).status()).isEqualTo(201);

        String internal = Exchange.internalToken(alice, "service-a", "project:read");
        var metric = get(METER + "?tag=kind:delegated&tag=outcome:issued", "api-gateway.p12", internal);
        assertThat(metric.statusCode()).as(metric.body()).isEqualTo(200);
        assertThat(metric.body()).contains("COUNT").doesNotContain("usr_").doesNotContain("alice").doesNotContain("eyJ");
        assertThat(get("https://tomcat.uagp.internal:8443/service-a/actuator/health", "api-gateway.p12", internal).body()).doesNotContain("diskSpace");

        assertThat(get(METER, "api-gateway.p12", null).statusCode()).as("no token").isEqualTo(401);
        assertThatThrownBy(() -> get(METER, null, internal)).as("no client certificate").isInstanceOf(Exception.class);
        assertThat(get(METER, "intruder.p12", internal).statusCode()).as("a trusted but unauthorized workload").isEqualTo(403);
        assertThat(get("https://tomcat.uagp.internal:8443/service-a/actuator/env", "api-gateway.p12", internal).statusCode()).as("no other endpoint").isIn(403, 404);
    }

    @Test
    void theGatewayHasNoRouteToTheServicesManagementPaths() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read");
        assertThat(new Gateway().get("/api/actuator/metrics", alice).status()).isEqualTo(403);
        assertThat(new Gateway().get("/service-a/actuator/metrics", alice).body()).as("only the client-side application shell is served here").doesNotContain("measurements");
    }
}
