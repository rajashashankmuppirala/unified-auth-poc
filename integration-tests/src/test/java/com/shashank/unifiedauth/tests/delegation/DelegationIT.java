package com.shashank.unifiedauth.tests.delegation;

import static com.shashank.unifiedauth.tests.delegation.DelegationSupport.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.tests.support.Exchange;
import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T144 (FR-037, FR-038, FR-056; AC-036, AC-037, AC-063, AC-066, AC-083): Service A acts for a person at Service B, within strict limits, with real tokens. */
@Tag("cross")
class DelegationIT {

    static final String BOB = "usr_00000000-0000-0000-0000-000000000002";

    private static String name() { return "deleg-" + Long.toString(System.nanoTime(), 36); }

    private static String createProject(String token, String visibility) throws Exception {
        var r = GW.post("/api/projects", token, "{\"name\":\"" + name() + "\",\"visibility\":\"" + visibility + "\"}");
        assertThat(r.status()).as(r.body()).isEqualTo(201);
        return (String) r.json().get("id");
    }

    @Test
    void aPermittedDelegationKeepsThePersonNamesServiceAAsActorAndTargetsServiceB() throws Exception {
        String external = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        String sourceSubject = claims(internalForA(external)).getSubject();
        String internalA = internalForA(external);
        long sourceExp = claims(internalA).getExpirationTime().toInstant().getEpochSecond();

        String delegated = delegatedToken(internalA, "report:read");
        var c = claims(delegated);
        assertThat(c.getSubject()).as("the original human subject").isEqualTo(sourceSubject).startsWith("usr_");
        assertThat(c.getAudience()).as("addressed to the target only").containsExactly("service-b");
        assertThat(c.getStringClaim("client_id")).isEqualTo("service-a");
        assertThat(c.getStringListClaim("scope")).as("only what was asked").containsExactly("report:read");
        assertThat(c.getStringClaim("token_use")).isEqualTo("internal");
        assertThat(c.getStringClaim("principal_type")).isEqualTo("user");
        Map<String, Object> act = c.getJSONObjectClaim("act");
        assertThat(act.get("sub")).as("Service A is the current actor").isEqualTo("service-a");
        assertThat(act.get("act")).as("the Gateway is the previous one").isEqualTo(Map.of("sub", "api-gateway"));
        assertThat(c.getStringListClaim("roles")).containsExactly("USER");
        assertThat(c.getExpirationTime().toInstant().getEpochSecond()).as("never outlives the token it came from").isLessThanOrEqualTo(sourceExp);
        if (c.getClaim("cnf") != null) assertThat(((Map<?, ?>) c.getClaim("cnf")).get("x5t#S256")).as("bound mode: bound to Service A's certificate, the one that asked").isNotNull();
        assertThat(delegated).isNotEqualTo(internalA);
    }

    @Test
    void theWholeJourneyThroughTheGatewayCreatesAReportOwnedByThePersonAndActedForByServiceA() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        String subject = claims(internalForA(alice)).getSubject();
        String project = createProject(alice, "PRIVATE");

        var created = GW.post("/api/projects/" + project + "/generate-report", alice, null);
        assertThat(created.status()).as(created.body()).isEqualTo(201);
        assertThat(created.json()).containsEntry("ownerId", subject).containsEntry("createdByActor", "service-a").containsEntry("projectId", project);

        var listed = GW.get("/api/projects/" + project + "/reports", alice);
        assertThat(listed.status()).isEqualTo(200);
        assertThat(listed.body()).contains((String) created.json().get("id"));

        var direct = GW.get("/api/reports/" + created.json().get("id"), alice);
        assertThat(direct.status()).as("the person sees their own report straight from Service B too").isEqualTo(200);
        assertThat(direct.json()).containsEntry("createdByActor", "service-a");
    }

    @Test
    void whatTheSourceDoesNotAllowCannotBeDelegated() throws Exception {
        String viewer = Gateway.userToken("victor", "USER_VICTOR_PASSWORD", "openid project:read report:read");
        String internal = Exchange.internalToken(viewer, "service-a", "project:read report:read");
        assertThat(delegate(internal, "report:read").status()).as("held scope").isEqualTo(200);
        var generate = delegate(internal, "report:generate");
        assertThat(generate.status()).isEqualTo(400);
        assertThat(Exchange.error(generate)).as("a viewer's token cannot gain generation").isEqualTo("invalid_scope");

        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        String internalA = internalForA(alice);
        for (String scope : new String[] {"report:admin", "report:system", "project:read", "pat:manage", "report:read report:admin", "report:read report:generate project:write"}) {
            var r = delegate(internalA, scope);
            assertThat(r.status()).as(scope).isEqualTo(400);
            assertThat(Exchange.error(r)).as(scope).isEqualTo("invalid_scope");
        }
        assertThat(delegate(internalA, "report:read report:generate").status()).as("both delegable scopes together").isEqualTo(200);
        assertThat(GW.post("/api/projects/prj-alice-1/generate-report", viewer, null).status()).as("through the Gateway too").isEqualTo(403);
    }

    @Test
    void everyProhibitedDelegationPathIsRefused() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        String internalA = internalForA(alice);
        String internalB = Exchange.internalToken(alice, "service-b", "report:read");
        String delegated = delegatedToken(internalA, "report:read");

        assertThat(Exchange.error(Exchange.exchange(Exchange.as("service-b.p12"), "service-b", internalB, "service-a", "project:read"))).as("B to A").isEqualTo("unauthorized_client");
        var gatewayDelegates = Exchange.exchange(Exchange.as("api-gateway.p12"), "api-gateway", internalA, "service-b", "report:read");
        assertThat(gatewayDelegates.status()).as("the Gateway exchanges only external tokens and PATs").isEqualTo(400);
        assertThat(Exchange.error(delegate(internalB, "report:read"))).as("a token not addressed to the caller").isEqualTo("invalid_target");
        var again = delegate(delegated, "report:read");
        assertThat(again.status()).as("a delegated token cannot be delegated again (one hop only)").isEqualTo(400);
        assertThat(Exchange.error(again)).isIn("invalid_request", "invalid_target");
        assertThat(Exchange.exchange(serviceA(), "service-a", internalA, "service-a", "project:read").status()).as("A to A").isEqualTo(400);
        assertThat(Exchange.exchange(serviceA(), "service-a", internalA, "identity-api", "pat:manage").status()).as("A to the identity API").isEqualTo(400);
        assertThat(Exchange.exchange(serviceA(), "service-a", alice, "service-b", "report:read").status()).as("an external token is not a delegation subject").isEqualTo(400);
        assertThat(Exchange.exchange(Exchange.as("intruder.p12"), "service-a", internalA, "service-b", "report:read").status()).as("a trusted but unregistered certificate claiming to be service-a").isIn(400, 401);
        assertThat(Exchange.exchange(Exchange.as("api-gateway.p12"), "service-a", internalA, "service-b", "report:read").status()).as("the Gateway's certificate claiming to be service-a").isIn(400, 401);
        assertThatThrownBy(() -> Exchange.exchange(new OAuthTestClient(), "service-a", internalA, "service-b", "report:read")).as("no certificate at all: the TLS handshake itself fails").isInstanceOf(Exception.class);
        String tampered = internalA.substring(0, internalA.length() - 4) + (internalA.endsWith("AAAA") ? "BBBB" : "AAAA");
        assertThat(delegate(tampered, "report:read").status()).isEqualTo(400);
        assertThat(delegate("not-a-token", "report:read").status()).isEqualTo(400);
    }

    @Test
    void aRevokedSourceCredentialStopsDelegationAtOnce() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        String internalA = internalForA(alice);
        assertThat(delegate(internalA, "report:read").status()).isEqualTo(200);
        var revoke = new OAuthTestClient().post("/oauth2/revoke", Map.of("client_id", "spa-app-a", "token", alice, "token_type_hint", "access_token"));
        assertThat(revoke.status()).isEqualTo(200);
        assertThat(Instant.now()).isBefore(claims(internalA).getExpirationTime().toInstant());
        var after = delegate(internalA, "report:read");
        assertThat(after.status()).as("the internal token itself has not expired, but its source is revoked").isEqualTo(400);
        assertThat(Exchange.error(after)).isEqualTo("invalid_request");
        assertThat(after.body()).doesNotContain("revoked").doesNotContain("eyJ");
    }

    @Test
    void aRevokedPersonalAccessTokenStopsDelegationToo() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        var pat = GW.post("/api/pats", alice, "{\"name\":\"" + name() + "\",\"scopes\":[\"project:read\",\"project:write\",\"report:read\",\"report:generate\"]}");
        assertThat(pat.status()).isEqualTo(201);
        String token = (String) pat.json().get("token");
        String project = createProject(alice, "PRIVATE");

        var viaPat = GW.post("/api/projects/" + project + "/generate-report", token, null);
        assertThat(viaPat.status()).as("a PAT is delegated like any other source: " + viaPat.body()).isEqualTo(201);
        assertThat(viaPat.json()).containsEntry("createdByActor", "service-a");

        String internalFromPat = internalFromPat(token);
        assertThat(delegate(internalFromPat, "report:read").status()).isEqualTo(200);
        assertThat(GW.call("DELETE", "/api/pats/" + pat.json().get("id"), alice, null).status()).isEqualTo(204);
        assertThat(delegate(internalFromPat, "report:read").status()).as("the PAT is revoked").isEqualTo(400);
    }

    @Test
    void aDisabledUserCannotBeActedForAnyMore() throws Exception {
        String bob = Gateway.userToken("bob", "USER_BOB_PASSWORD", USER_SCOPES);
        String internal = internalForA(bob);
        assertThat(delegate(internal, "report:read").status()).isEqualTo(200);
        String admin = Gateway.userToken("carol", "USER_CAROL_PASSWORD", "openid identity:admin project:read");
        try {
            assertThat(GW.post("/api/admin/users/" + BOB + "/disable", admin, "{}").status()).isIn(200, 204);
            var r = delegate(internal, "report:read");
            assertThat(r.status()).isEqualTo(400);
            assertThat(Exchange.error(r)).isEqualTo("invalid_request");
        } finally {
            assertThat(GW.post("/api/admin/users/" + BOB + "/enable", admin, "{}").status()).isIn(200, 204);
        }
        assertThat(delegate(internal, "report:read").status()).as("and once enabled again").isEqualTo(200);
    }

    @Test
    void aDelegableScopeGrantsNothingAtTheServiceThatMerelyCarriesIt() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        String reportOnly = Exchange.internalToken(alice, "service-a", "report:read report:generate");      // a token for Service A that holds ONLY delegable scopes
        assertThat(claims(reportOnly).getStringListClaim("scope")).containsExactlyInAnyOrder("report:read", "report:generate");
        for (String path : new String[] {"/service-a/api/projects", "/service-a/api/demo/context"}) {
            assertThat(service("api-gateway.p12", "GET", path, reportOnly, null).statusCode()).as(path + ": report scopes are not Service A's authority").isEqualTo(403);
        }
        assertThat(service("api-gateway.p12", "POST", "/service-a/api/projects/prj-alice-1/generate-report", reportOnly, "{}").statusCode()).as("nor does it open the delegated operation").isEqualTo(403);
        String projectToken = internalForA(alice);
        assertThat(service("api-gateway.p12", "GET", "/service-a/api/projects", projectToken, null).statusCode()).as("control: the same person with a project scope").isEqualTo(200);
    }
}
