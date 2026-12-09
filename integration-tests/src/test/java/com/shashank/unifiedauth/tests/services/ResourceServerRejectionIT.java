package com.shashank.unifiedauth.tests.services;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Exchange;
import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T084: real tokens of every wrong kind are refused by the services and by the Gateway, with 401 and no detail. */
@Tag("cross")
class ResourceServerRejectionIT {

    static final String TOMCAT = "https://tomcat.uagp.internal:8443";

    HttpResponse<String> service(String path, String token) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(TOMCAT + path));
        if (token != null) b.header("Authorization", "Bearer " + token);
        return Exchange.tomcatClient("api-gateway.p12").send(b.GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    private void refused(HttpResponse<String> r) {
        assertThat(r.statusCode()).isEqualTo(401);
        assertThat(r.body()).doesNotContain("eyJ").doesNotContain("audience").doesNotContain("expired").doesNotContain("signature").doesNotContain("Exception");
    }

    @Test
    void servicesRefuseTamperedWrongAudienceExternalAndIdTokens() throws Exception {
        var tokens = new OAuthTestClient();
        String v = OAuthTestClient.verifier();
        String redirect = tokens.signInAndAuthorize("alice", OAuthTestClient.env("USER_ALICE_PASSWORD"), "spa-app-a", OAuthTestClient.APP_A_REDIRECT, "openid project:read report:read", OAuthTestClient.challenge(v), "S256");
        var res = tokens.redeem("spa-app-a", OAuthTestClient.APP_A_REDIRECT, OAuthTestClient.query(redirect).get("code"), v);
        String external = (String) res.json().get("access_token"), idToken = (String) res.json().get("id_token");
        String internalA = Exchange.internalToken(external, "service-a", "project:read");
        String internalB = Exchange.internalToken(external, "service-b", "report:read");
        assertThat(service("/service-a/api/projects", internalA).statusCode()).as("control").isEqualTo(200);
        String tampered = internalA.substring(0, internalA.length() - 4) + (internalA.endsWith("AAAA") ? "BBBB" : "AAAA");
        refused(service("/service-a/api/projects", tampered));
        refused(service("/service-a/api/projects", internalB));
        refused(service("/service-b/api/reports", internalA));
        refused(service("/service-a/api/projects", external));
        refused(service("/service-a/api/projects", idToken));
        refused(service("/service-a/api/projects", "pat_0123456789abcdef_" + "A".repeat(43)));
        refused(service("/service-a/api/projects", "garbage"));
    }

    @Test
    void anInternalTokenIsUselessAtTheGateway() throws Exception {
        String external = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read");
        String internal = Exchange.internalToken(external, "service-a", "project:read");
        var r = new Gateway().get("/api/projects", internal);
        assertThat(r.status()).isEqualTo(401);
        assertThat(r.body()).doesNotContain("eyJ");
    }
}
