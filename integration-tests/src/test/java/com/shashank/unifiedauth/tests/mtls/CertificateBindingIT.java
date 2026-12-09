package com.shashank.unifiedauth.tests.mtls;

import static com.shashank.unifiedauth.tests.mtls.BindingSupport.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.shashank.unifiedauth.tests.support.Exchange;
import com.shashank.unifiedauth.tests.support.Gateway;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * T151 (FR-036, UC-17; AC-035, AC-052). TWO different protections are tested here and must not be confused:
 * <ul>
 *   <li><b>mTLS transport authentication</b> (always on): the connection must present a certificate from the workload CA, and the certificate's identity must be the one
 *       registered for the token's client. A token is a bearer credential at this level: any holder presenting the right identity is accepted.</li>
 *   <li><b>Certificate-bound access tokens</b> (only when {@code UAGP_BINDING=true}): the token carries {@code cnf.x5t#S256}, and the service also requires that thumbprint to equal
 *       the presented certificate. A second key pair with the SAME identity is then refused.</li>
 * </ul>
 * Each test states which mode it needs; the whole class runs in both configurations.
 */
@Tag("cross")
class CertificateBindingIT {

    static String external;
    static boolean bound;

    @BeforeAll
    static void mode() throws Exception {
        external = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        bound = bound(external);
        System.out.println("CERTIFICATE BINDING MODE: " + (bound ? "bound" : "unbound (bearer over mTLS)"));
    }

    @Test
    void theLegitimateGatewayCertificateAndItsTokenSucceedInEitherMode() throws Exception {
        String token = internalToken("api-gateway.p12", external, "service-a", "project:read");
        assertThat(call("api-gateway.p12", "GET", "/service-a/api/projects", token).statusCode()).isEqualTo(200);
    }

    @Test
    void inBoundModeTheTokenCarriesTheThumbprintOfTheCertificateThatRequestedIt() throws Exception {
        assumeTrue(bound, "needs UAGP_BINDING=true");
        String token = internalToken("api-gateway.p12", external, "service-a", "project:read");
        assertThat(cnf(token)).isEqualTo(thumbprint("api-gateway.p12")).hasSize(43);
        assertThat(claims(token).getStringClaim("client_id")).isEqualTo("api-gateway");
    }

    @Test
    void inUnboundModeTheTokenHasNoConfirmationClaimAndIsABearerCredentialOverMutualTls() throws Exception {
        assumeFalse(bound, "needs unbound mode");
        String token = internalToken("api-gateway.p12", external, "service-a", "project:read");
        assertThat(claims(token).getClaim("cnf")).isNull();
        assertThat(call("api-gateway-2.p12", "GET", "/service-a/api/projects", token).statusCode())
                .as("another key pair of the SAME identity is accepted: the transport proved WHO, nothing ties the token to WHICH key").isEqualTo(200);
    }

    @Test
    void inBoundModeAValidTokenPresentedWithAnotherKeyPairOfTheSameIdentityFails() throws Exception {
        assumeTrue(bound, "needs UAGP_BINDING=true");
        String token = internalToken("api-gateway.p12", external, "service-a", "project:read");
        HttpResponse<String> r = call("api-gateway-2.p12", "GET", "/service-a/api/projects", token);
        assertThat(r.statusCode()).as("same DN, same CA, valid token, different key").isEqualTo(403);
        assertThat(r.body()).doesNotContain(thumbprint("api-gateway.p12")).doesNotContain("x5t").doesNotContain("cnf").doesNotContain("eyJ");
    }

    @Test
    void inBoundModeOnlyTheKeyPairThatRequestedTheTokenCanUseIt() throws Exception {
        assumeTrue(bound, "needs UAGP_BINDING=true");
        String second = internalToken("api-gateway-2.p12", external, "service-a", "project:read");
        assertThat(cnf(second)).isEqualTo(thumbprint("api-gateway-2.p12")).isNotEqualTo(thumbprint("api-gateway.p12"));
        assertThat(call("api-gateway-2.p12", "GET", "/service-a/api/projects", second).statusCode()).isEqualTo(200);
        assertThat(call("api-gateway.p12", "GET", "/service-a/api/projects", second).statusCode()).as("the other key pair cannot replay it").isEqualTo(403);
    }

    @Test
    void aGatewayTokenCannotBeReplayedByAnotherWorkloadInEitherMode() throws Exception {
        String token = internalToken("api-gateway.p12", external, "service-a", "project:read");
        assertThat(call("service-a.p12", "GET", "/service-a/api/projects", token).statusCode()).as("a registered workload with its own certificate").isEqualTo(403);
        assertThat(call("service-b.p12", "GET", "/service-a/api/projects", token).statusCode()).isEqualTo(403);
        assertThat(call("intruder.p12", "GET", "/service-a/api/projects", token).statusCode()).as("trusted CA, unauthorized workload").isEqualTo(403);
    }

    @Test
    void aMissingOrUntrustedCertificateFailsTheHandshakeInEitherMode() throws Exception {
        String token = internalToken("api-gateway.p12", external, "service-a", "project:read");
        assertThatThrownBy(() -> call(null, "GET", "/service-a/api/projects", token)).as("no client certificate").isInstanceOf(Exception.class);
        assertThatThrownBy(() -> call("rogue.p12", "GET", "/service-a/api/projects", token)).as("a certificate from an untrusted CA with the Gateway's name").isInstanceOf(Exception.class);
        assertThatThrownBy(() -> call("expired.p12", "GET", "/service-a/api/projects", token)).as("an expired certificate").isInstanceOf(Exception.class);
    }

    @Test
    void theIdentityApiEnforcesTheSameRuleBecauseItUsesTheSameValidators() throws Exception {
        String token = internalToken("api-gateway.p12", external, "identity-api", "pat:manage");
        java.net.http.HttpRequest.Builder b = java.net.http.HttpRequest.newBuilder(java.net.URI.create(Exchange.PRIVATE + "/api/pats")).header("Authorization", "Bearer " + token).GET();
        int withRightKey = Exchange.tomcatClient("api-gateway.p12").send(b.build(), java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode();
        int withOtherKey = Exchange.tomcatClient("api-gateway-2.p12").send(b.build(), java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode();
        assertThat(withRightKey).isEqualTo(200);
        assertThat(withOtherKey).as(bound ? "bound: refused" : "unbound: bearer over mTLS").isEqualTo(bound ? 403 : 200);
    }
}
