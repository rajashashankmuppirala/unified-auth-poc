package com.shashank.unifiedauth.tests.mtls;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.tests.support.Exchange;
import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T092 (flows 3 to 5 at the connection level): Tomcat demands a workload certificate; the service checks who presents the token. */
@Tag("private")
class MutualTlsIT {

    static final String TOMCAT = "https://tomcat.uagp.internal:8443";

    static HttpResponse<String> get(HttpClient c, String base, String path, String token) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + path));
        if (token != null) b.header("Authorization", "Bearer " + token);
        return c.send(b.GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    String internalTokenForServiceA() throws Exception {
        return Exchange.internalToken(Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read"), "service-a", "project:read");
    }

    @Test
    void theGatewayCertificateWithItsOwnTokenIsServed() throws Exception {
        var r = get(Exchange.tomcatClient("api-gateway.p12"), TOMCAT, "/service-a/api/demo/context", internalTokenForServiceA());
        assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
        assertThat(r.body()).contains("\"audience\":\"service-a\"").contains("\"actor\":\"api-gateway\"");
    }

    @Test
    void aConnectionWithoutAnAcceptableCertificateFailsTheHandshake() throws Exception {
        String token = internalTokenForServiceA();
        assertThatThrownBy(() -> get(Exchange.tomcatClient(null), TOMCAT, "/service-a/api/projects", token)).as("no certificate").isInstanceOf(java.io.IOException.class);
        assertThatThrownBy(() -> get(Exchange.tomcatClient("rogue.p12"), TOMCAT, "/service-a/api/projects", token)).as("certificate from an untrusted CA").isInstanceOf(java.io.IOException.class);
        assertThatThrownBy(() -> get(Exchange.tomcatClient("expired.p12"), TOMCAT, "/service-a/api/projects", token)).as("expired certificate").isInstanceOf(java.io.IOException.class);
    }

    @Test
    void aTrustedButUnregisteredWorkloadHoldingAValidTokenIsRefusedAtThePresenterCheck() throws Exception {
        String token = internalTokenForServiceA();
        assertThat(get(Exchange.tomcatClient("intruder.p12"), TOMCAT, "/service-a/api/projects", token).statusCode()).isEqualTo(403);
        assertThat(get(Exchange.tomcatClient("service-b.p12"), TOMCAT, "/service-a/api/projects", token).statusCode()).as("another registered workload").isEqualTo(403);
    }

    @Test
    void aTokenWithoutACredentialIsA401EvenWithAValidCertificate() throws Exception {
        assertThat(get(Exchange.tomcatClient("api-gateway.p12"), TOMCAT, "/service-a/api/projects", null).statusCode()).isEqualTo(401);
    }

    @Test
    void aServerNameThatIsNotInTheCertificateIsRefused() throws Exception {
        String ip = InetAddress.getByName("tomcat.uagp.internal").getHostAddress();
        assertThatThrownBy(() -> get(Exchange.tomcatClient("api-gateway.p12"), "https://" + ip + ":8443", "/service-a/api/projects", null)).as("hostname verification stays on").isInstanceOf(java.io.IOException.class);
    }

    @Test
    void bothServicesRunInOneTomcatWithTheirOwnAudiences() throws Exception {
        String user = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read report:read");
        String forB = Exchange.internalToken(user, "service-b", "report:read");
        var client = Exchange.tomcatClient("api-gateway.p12");
        assertThat(get(client, TOMCAT, "/service-b/api/reports", forB).statusCode()).isEqualTo(200);
        assertThat(get(client, TOMCAT, "/service-a/api/projects", forB).statusCode()).as("a Service B token is refused at Service A").isEqualTo(401);
        assertThat(get(client, TOMCAT, "/service-b/api/reports", Exchange.internalToken(user, "service-a", "project:read")).statusCode()).as("and the reverse").isEqualTo(401);
    }
}
