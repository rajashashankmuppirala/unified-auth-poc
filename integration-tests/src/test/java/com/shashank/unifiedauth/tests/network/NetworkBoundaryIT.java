package com.shashank.unifiedauth.tests.network;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.tests.support.Exchange;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T089 (AC-033, AC-056): from the edge network, Tomcat and the private Authorization Server listener are not reachable, even with a real workload certificate. */
@Tag("public")
class NetworkBoundaryIT {

    private static void refusesConnections(String host, int port) {
        assertThatThrownBy(() -> { try (Socket s = new Socket()) { s.connect(new InetSocketAddress(host, port), 3000); } })
                .as("%s:%d must not accept a connection from the edge network", host, port).isInstanceOf(java.io.IOException.class);
    }

    @Test
    void tomcatAndThePrivateNamesDoNotResolveOnTheEdgeNetwork() {
        for (String name : new String[] {"tomcat.uagp.internal", "auth.uagp.internal"}) {
            assertThatThrownBy(() -> InetAddress.getByName(name)).as(name).isInstanceOf(UnknownHostException.class);
        }
    }

    @Test
    void thePrivateListenerPortIsNotOpenOnTheAddressesTheEdgeCanReach() throws Exception {
        refusesConnections("auth.uagp.test", 9443);                    // the AS is on the edge network under this name, but its private connector is bound to the backend interface only
        refusesConnections("app-a.uagp.test", 9443);
        refusesConnections("auth.uagp.test", 8443);                    // and no business port either
        refusesConnections("app-a.uagp.test", 8080);
        refusesConnections("auth.uagp.test", 9001);                    // management ports are not exposed
        refusesConnections("app-a.uagp.test", 9001);
    }

    @Test
    void aValidWorkloadCertificateDoesNotHelpFromTheEdge() {
        assertThatThrownBy(() -> Exchange.tomcatClient("api-gateway.p12").send(HttpRequest.newBuilder(URI.create("https://auth.uagp.test:9443/oauth2/token")).GET().build(), HttpResponse.BodyHandlers.ofString()))
                .isInstanceOf(java.io.IOException.class);
        assertThatThrownBy(() -> Exchange.tomcatClient("api-gateway.p12").send(HttpRequest.newBuilder(URI.create("https://tomcat.uagp.internal:8443/service-a/api/projects")).GET().build(), HttpResponse.BodyHandlers.ofString()))
                .isInstanceOf(java.io.IOException.class);
    }

    @Test
    void onlyTheGatewayAnswersBusinessRequestsOnTheEdge() throws Exception {
        var c = com.shashank.unifiedauth.tests.support.Tls.client();
        var r = c.send(HttpRequest.newBuilder(URI.create("https://app-a.uagp.test:8443/api/projects")).GET().build(), HttpResponse.BodyHandlers.ofString());
        assertThat(r.statusCode()).isEqualTo(401);                       // the Gateway, not a service: a service would have demanded a client certificate at the handshake
    }
}
