package com.shashank.unifiedauth.tests.delegation;

import static com.shashank.unifiedauth.tests.delegation.DelegationSupport.*;
import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Exchange;
import com.shashank.unifiedauth.tests.support.Gateway;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T145 (FR-039, UC-19; AC-038, AC-039): Service A acts as ITSELF. The token has no human, Service B decides on its own, and a person cannot reach the machine-only endpoint. */
@Tag("cross")
class MachineCallIT {

    @Test
    void aMachineTokenHasAMachineSubjectNoActorNoRolesAndOnlyServiceBsSystemScope() throws Exception {
        var r = machine("report:system");
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.json()).doesNotContainKey("refresh_token");
        var c = claims((String) r.json().get("access_token"));
        assertThat(c.getSubject()).as("the service itself, never a person").isEqualTo("service-a");
        assertThat(c.getAudience()).containsExactly("service-b");
        assertThat(c.getStringListClaim("scope")).containsExactly("report:system");
        assertThat(c.getStringClaim("principal_type")).isEqualTo("machine");
        assertThat(c.getStringClaim("token_use")).isEqualTo("internal");
        assertThat(c.getClaim("act")).as("no actor: nobody acts for anybody").isNull();
        assertThat(c.getClaim("roles")).isNull();
        assertThat(c.getStringClaim("auth_method")).isEqualTo("client_credentials");
        assertThat(c.getSubject()).doesNotStartWith("usr_");
    }

    @Test
    void aMachineCannotAskForMoreThanItsPolicyOrNameAPerson() throws Exception {
        for (String scope : new String[] {"report:read", "report:admin", "project:admin", "report:system report:read", "pat:manage"}) {
            var r = machine(scope);
            assertThat(r.status()).as(scope).isEqualTo(400);
            assertThat(Exchange.error(r)).as(scope).isEqualTo("invalid_scope");
        }
        var impersonate = serviceA().post(Exchange.PRIVATE + "/oauth2/token", java.util.Map.of("grant_type", "client_credentials", "client_id", "service-a", "scope", "report:system",
                "sub", "usr_00000000-0000-0000-0000-000000000001", "username", "alice", "principal_type", "user", "act", "x"));
        if (impersonate.status() == 200) {
            var c = claims((String) impersonate.json().get("access_token"));
            assertThat(c.getSubject()).as("extra parameters are ignored: still the machine").isEqualTo("service-a");
            assertThat(c.getStringClaim("principal_type")).isEqualTo("machine");
        } else {
            assertThat(impersonate.status()).isEqualTo(400);
        }
        assertThat(Exchange.as("service-b.p12").post(Exchange.PRIVATE + "/oauth2/token", java.util.Map.of("grant_type", "client_credentials", "client_id", "service-b", "scope", "report:system")).status())
                .as("service-b has no machine-call entry").isEqualTo(400);
        assertThat(Exchange.as("intruder.p12").post(Exchange.PRIVATE + "/oauth2/token", java.util.Map.of("grant_type", "client_credentials", "client_id", "service-a", "scope", "report:system")).status())
                .as("another certificate cannot be service-a").isIn(400, 401);
    }

    @Test
    void aMachineTokenCannotBeUsedAsAPersonsDelegationSource() throws Exception {
        String machineToken = (String) machine("report:system").json().get("access_token");
        var r = Exchange.exchange(serviceA(), "service-a", machineToken, "service-b", "report:read");
        assertThat(r.status()).as("a machine token carries no human to act for").isEqualTo(400);
    }

    @Test
    void serviceBEnforcesMachineRulesItself() throws Exception {
        String machine = (String) machine("report:system").json().get("access_token");
        var rebuild = service("service-a.p12", "POST", "/service-b/api/internal/reports/rebuild", machine, null);
        assertThat(rebuild.statusCode()).as(rebuild.body()).isEqualTo(200);
        assertThat(rebuild.body()).contains("\"performedBy\":\"service-a\"").contains("\"principalType\":\"machine\"");
        assertThat(service("service-a.p12", "GET", "/service-b/api/reports", machine, null).statusCode()).as("no report:read in a machine token").isEqualTo(403);
        assertThat(service("service-a.p12", "POST", "/service-b/api/reports/generate", machine, "{\"title\":\"x\"}").statusCode()).as("a machine cannot generate as a user").isEqualTo(403);
        assertThat(service("service-a.p12", "GET", "/service-a/api/projects", machine, null).statusCode()).as("and it is not addressed to Service A at all").isEqualTo(401);
        assertThat(service("api-gateway.p12", "POST", "/service-b/api/internal/reports/rebuild", machine, null).statusCode()).as("presented by a workload that is not service-a: authenticated, not authorized").isEqualTo(403);
    }

    @Test
    void aPersonCannotReachTheMachineOnlyEndpointNotEvenAnAdministrator() throws Exception {
        String carol = Gateway.userToken("carol", "USER_CAROL_PASSWORD", "openid project:read report:read report:generate");
        String userForB = Exchange.internalToken(carol, "service-b", "report:read report:generate");
        assertThat(service("api-gateway.p12", "POST", "/service-b/api/internal/reports/rebuild", userForB, null).statusCode()).as("an ADMIN's token at the machine endpoint").isEqualTo(403);
        var asksForSystem = Exchange.exchange(Exchange.as("api-gateway.p12"), "api-gateway", carol, "service-b", "report:system");
        assertThat(asksForSystem.status()).as("policy never issues the machine scope to a person").isEqualTo(400);
        assertThat(Exchange.error(asksForSystem)).isEqualTo("invalid_scope");
        assertThat(GW.post("/api/internal/reports/rebuild", carol, "{}").status()).as("and the Gateway has no route to it").isEqualTo(403);
        String delegated = delegatedToken(Exchange.internalToken(carol, "service-a", "project:read report:read"), "report:read");
        assertThat(service("service-a.p12", "POST", "/service-b/api/internal/reports/rebuild", delegated, null).statusCode()).as("a delegated token, even Service A presenting it").isEqualTo(403);
    }

    @Test
    void theControlledRebuildThroughTheGatewayNeedsAnAdministratorAndPassesNoUser() throws Exception {
        String carol = Gateway.userToken("carol", "USER_CAROL_PASSWORD", "openid project:read project:admin report:read");
        var r = GW.post("/api/admin/projects/rebuild-reports", carol, "{}");
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        assertThat(r.json()).containsEntry("performedBy", "service-a").containsEntry("principalType", "machine");
        assertThat(r.body()).doesNotContain("usr_").doesNotContain("carol");
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        assertThat(GW.post("/api/admin/projects/rebuild-reports", alice, "{}").status()).isEqualTo(403);
        assertThat(GW.post("/api/admin/projects/rebuild-reports", null, "{}").status()).isEqualTo(401);
        String automation = Gateway.machineToken();
        assertThat(GW.post("/api/admin/projects/rebuild-reports", automation, "{}").status()).as("an external machine client is not an administrator").isEqualTo(403);
    }
}
