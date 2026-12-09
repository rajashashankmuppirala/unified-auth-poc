package com.shashank.unifiedauth.tests.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Gateway;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T082 (flows 1 to 5): an external token, a protected Gateway endpoint, exchange, validation inside the service. */
@Tag("public")
class MachineAccessIT {

    final Gateway gw = new Gateway();

    @Test
    void aMachineTokenReadsPublishedReportsThroughTheGatewayAndNothingPrivate() throws Exception {
        String machine = Gateway.machineToken();
        var list = gw.get("/api/reports", machine);
        assertThat(list.status()).as(list.body()).isEqualTo(200);
        assertThat(list.body()).contains("rpt-alice-2", "rpt-carol-1").doesNotContain("rpt-alice-1").doesNotContain("rpt-bob-1");
        assertThat(list.headers().firstValue("X-UAGP-Exchange")).hasValue("aud=service-b;outcome=issued");
        assertThat(list.headers().firstValue("X-Request-ID")).isPresent();
        assertThat(list.headers().firstValue("Set-Cookie")).isEmpty();
        assertThat(gw.get("/api/reports/rpt-alice-2", machine).status()).isEqualTo(200);
        assertThat(gw.get("/api/reports/rpt-alice-1", machine).status()).as("a private report is invisible to a machine").isEqualTo(404);
    }

    @Test
    void aMachineCannotWriteOrReachServiceA() throws Exception {
        String machine = Gateway.machineToken();
        assertThat(gw.post("/api/reports/generate", machine, "{\"title\":\"x\"}").status()).isEqualTo(403);
        assertThat(gw.get("/api/projects", machine).status()).as("the token does not carry project:read").isEqualTo(403);
        assertThat(gw.get("/api/pats", machine).status()).isEqualTo(403);
    }

    @Test
    void aUserTokenReachesServiceAAndTheServiceSeesTheValidatedInternalIdentity() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read project:write report:read report:generate");
        var ctx = gw.get("/api/demo/context", alice);
        assertThat(ctx.status()).as(ctx.body()).isEqualTo(200);
        var json = ctx.json();
        assertThat(json.get("principalId")).isEqualTo("usr_00000000-0000-0000-0000-000000000001");
        assertThat(json.get("principalType")).isEqualTo("user");
        assertThat(json.get("audience")).isEqualTo("service-a");
        assertThat(json.get("actor")).isEqualTo("api-gateway");
        assertThat(json.get("mechanism")).isEqualTo("interactive");
        boolean bindingOn = "true".equals(System.getenv("UAGP_BINDING"));      // the mode the stack was started in (passed to the runner)
        assertThat(json.get("certificateBound")).as("the service reports whether the token it validated carried a certificate binding: true exactly when binding is on").isEqualTo(bindingOn);
        assertThat(ctx.body()).doesNotContain("eyJ");
        assertThat(gw.get("/api/projects", alice).body()).contains("prj-alice-1", "prj-alice-2", "prj-carol-1").doesNotContain("prj-bob-1");
        assertThat(gw.get("/api/reports", alice).body()).contains("rpt-alice-1", "rpt-alice-2").doesNotContain("rpt-bob-1");
    }
}
