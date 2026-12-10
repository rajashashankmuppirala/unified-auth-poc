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

/** T089 (AC-033, AC-056): from the edge network, Tomcat and the private Authorization Server listener are not reachable, while the public listener is reachable. */
@Tag("public")
class NetworkBoundaryIT {

    private static void refusesConnections(String host, int port) {
        assertThatThrownBy(() -> { try (Socket s = new Socket()) { s.connect(new InetSocketAddress(host, port), 3000); } })
                .as("%s:%d must not accept a connection from the edge network", host, port).isInstanceOf(java.io.IOException.class);
    }

    @Test
    void tomcatAndThePrivateNamesDoNotResolveOnTheEdgeNetwork() {
        for (String name : new String[] {"tomcat.uagp.internal", "auth.uagp.internal", "idp.uagp.internal"}) {
            assertThatThrownBy(() -> InetAddress.getByName(name)).as(name).isInstanceOf(UnknownHostException.class);
        }
    }

    @Test
    void thePrivateListenerPortIsNotOpenOnTheAddressesTheEdgeCanReach() throws Exception {
        refusesConnections("auth.uagp.localhost", 9101);                    // public names resolve to the Gateway
        refusesConnections("app-a.uagp.localhost", 9101);
        refusesConnections("auth.uagp.localhost", 9100);
        refusesConnections("idp.uagp.localhost", 8081);
        refusesConnections("auth.uagp.localhost", 8082);
        refusesConnections("app-a.uagp.localhost", 8082);
        refusesConnections("auth.uagp.localhost", 9001);                    // management ports are not exposed
        refusesConnections("app-a.uagp.localhost", 9001);
    }

    @Test
    void backendEndpointsAreUnreachableFromTheEdge() {
        assertThatThrownBy(() -> Exchange.tomcatClient().send(HttpRequest.newBuilder(URI.create("http://auth.uagp.localhost:9101/oauth2/token")).GET().build(), HttpResponse.BodyHandlers.ofString()))
                .isInstanceOf(java.io.IOException.class);
        assertThatThrownBy(() -> Exchange.tomcatClient().send(HttpRequest.newBuilder(URI.create("http://tomcat.uagp.internal:8082/service-a/api/projects")).GET().build(), HttpResponse.BodyHandlers.ofString()))
                .isInstanceOf(java.io.IOException.class);
    }

    @Test
    void onlyTheGatewayAnswersBusinessRequestsOnTheEdge() throws Exception {
        var c = com.shashank.unifiedauth.tests.support.HttpClients.client();
        var r = c.send(HttpRequest.newBuilder(URI.create("http://app-a.uagp.localhost:8080/api/projects")).GET().build(), HttpResponse.BodyHandlers.ofString());
        assertThat(r.statusCode()).isEqualTo(401);
    }
}
