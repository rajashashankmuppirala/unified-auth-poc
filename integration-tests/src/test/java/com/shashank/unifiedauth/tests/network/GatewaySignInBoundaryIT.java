package com.shashank.unifiedauth.tests.network;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("public")
class GatewaySignInBoundaryIT {

    @Test
    void publicSignInHostsExposeOnlyBrowserFacingRoutes() throws Exception {
        OAuthTestClient client = new OAuthTestClient();
        assertThat(client.get("/login").status()).isEqualTo(200);
        assertThat(client.post("/oauth2/introspect", Map.of("token", "unused")).status()).isEqualTo(404);
        assertThat(client.get("/api/pats").status()).isEqualTo(404);
        assertThat(client.get("http://idp.uagp.localhost:8080/admin/").status()).isEqualTo(404);
    }

    @Test
    void authorizationRedirectUsesTheConfiguredGatewayHost() throws Exception {
        OAuthTestClient client = new OAuthTestClient();
        String path = "/oauth2/authorize?response_type=code&client_id=spa-app-a"
                + "&redirect_uri=" + URLEncoder.encode(OAuthTestClient.APP_A_REDIRECT, StandardCharsets.UTF_8)
                + "&scope=openid&code_challenge=" + OAuthTestClient.challenge(OAuthTestClient.verifier())
                + "&code_challenge_method=S256";
        var response = client.get(path, "Accept", "text/html", "X-Forwarded-Host", "untrusted.example",
                "X-Forwarded-Proto", "https", "X-Forwarded-Port", "443");
        assertThat(response.status()).isIn(302, 303);
        assertThat(URI.create(OAuthTestClient.BASE).resolve(response.location()).toString())
                .isEqualTo("http://auth.uagp.localhost:8080/login");
    }
}
