package com.shashank.unifiedauth.tests.mtls;

import static com.shashank.unifiedauth.tests.mtls.BindingSupport.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.shashank.unifiedauth.tests.delegation.DelegationSupportBridge;
import com.shashank.unifiedauth.tests.support.Exchange;
import com.shashank.unifiedauth.tests.support.Gateway;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T152 (AC-035, AC-052, AC-064; UC-16, UC-17): extended certificate cases, in whichever mode the stack is running. */
@Tag("cross")
class ExtendedCertificateIT {

    static String external;
    static boolean bound;

    @BeforeAll
    static void mode() throws Exception {
        external = Gateway.userToken("alice", "USER_ALICE_PASSWORD", USER_SCOPES);
        bound = bound(external);
    }

    @Test
    void aRegeneratedCertificateWithANewKeyAndTheSameIdentityIsAcceptedUnboundAndOnlyItsOwnTokensWorkBound() throws Exception {
        // api-gateway-2 stands for the Gateway certificate after regeneration: same subject, same CA, a NEW key pair
        String oldToken = internalToken("api-gateway.p12", external, "service-a", "project:read");
        String newToken = internalToken("api-gateway-2.p12", external, "service-a", "project:read");
        assertThat(call("api-gateway-2.p12", "GET", "/service-a/api/projects", newToken).statusCode()).as("its own token").isEqualTo(200);
        assertThat(call("api-gateway.p12", "GET", "/service-a/api/projects", oldToken).statusCode()).as("the old pair with its own token").isEqualTo(200);
        int crossOld = call("api-gateway-2.p12", "GET", "/service-a/api/projects", oldToken).statusCode();
        int crossNew = call("api-gateway.p12", "GET", "/service-a/api/projects", newToken).statusCode();
        if (bound) assertThat(new int[] {crossOld, crossNew}).as("bound: each token only with the key pair that asked for it").containsExactly(403, 403);
        else assertThat(new int[] {crossOld, crossNew}).as("unbound: the identity is what is checked").containsExactly(200, 200);
    }

    @Test
    void serviceAToServiceBWithTheWrongCertificateFailsInEitherModeAndTheRightOneWorks() throws Exception {
        String internalA = internalToken("api-gateway.p12", external, "service-a", "project:read project:write report:read report:generate");
        var ex = Exchange.exchange(Exchange.as("service-a.p12"), "service-a", internalA, "service-b", "report:read");
        assertThat(ex.status()).isEqualTo(200);
        String delegated = (String) ex.json().get("access_token");
        if (bound) assertThat(cnf(delegated)).as("bound to Service A's certificate, not to the Gateway's").isEqualTo(thumbprint("service-a.p12")).isNotEqualTo(cnf(internalA));
        assertThat(call("service-a.p12", "GET", "/service-b/api/reports", delegated).statusCode()).isEqualTo(200);
        assertThat(call("api-gateway.p12", "GET", "/service-b/api/reports", delegated).statusCode()).as("the Gateway's certificate").isEqualTo(403);
        assertThat(call("intruder.p12", "GET", "/service-b/api/reports", delegated).statusCode()).as("a trusted but unauthorized workload").isEqualTo(403);
    }

    @Test
    void theDelegationInputTokenIsNotComparedWithServiceAsCertificate() throws Exception {
        assumeTrue(bound, "only meaningful when tokens are bound");
        String internalA = internalToken("api-gateway.p12", external, "service-a", "project:read report:read");
        assertThat(cnf(internalA)).as("the input is bound to the GATEWAY's certificate").isEqualTo(thumbprint("api-gateway.p12")).isNotEqualTo(thumbprint("service-a.p12"));
        assertThat(Exchange.exchange(Exchange.as("service-a.p12"), "service-a", internalA, "service-b", "report:read").status())
                .as("Service A presents it as a SUBJECT; the binding applies where a token is used as a credential, not when it is exchanged").isEqualTo(200);
    }

    @Test
    void aMachineTokenIsBoundToServiceAsCertificateWhenBindingIsOn() throws Exception {
        var r = DelegationSupportBridge.machine("report:system");
        assertThat(r.status()).isEqualTo(200);
        String token = (String) r.json().get("access_token");
        if (bound) assertThat(cnf(token)).isEqualTo(thumbprint("service-a.p12"));
        assertThat(call("service-a.p12", "POST", "/service-b/api/internal/reports/rebuild", token).statusCode()).isEqualTo(200);
        assertThat(call("intruder.p12", "POST", "/service-b/api/internal/reports/rebuild", token).statusCode()).isEqualTo(403);
    }

    @Test
    void refusalsNameNoSecretAndNoCertificateDetail() throws Exception {
        String token = internalToken("api-gateway.p12", external, "service-a", "project:read");
        for (String p12 : new String[] {"api-gateway-2.p12", "service-a.p12", "intruder.p12", "service-b.p12"}) {
            HttpResponse<String> r = call(p12, "GET", "/service-a/api/projects", token);
            assertThat(r.body()).as(p12).doesNotContain("eyJ").doesNotContain("x5t").doesNotContain("CN=").doesNotContain("thumbprint").doesNotContain(thumbprint("api-gateway.p12")).doesNotContain("Exception");
        }
    }
}
