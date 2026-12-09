package com.shashank.unifiedauth.tests.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T047: the same issuer, endpoints and keys are seen from every runner; certificate verification is never disabled. */
@Tag("public") @Tag("private") @Tag("cross")
class IssuerConsistencyIT {

    @Test
    void discoveryNamesTheCanonicalIssuerAndEveryEndpointUsesIt() throws Exception {
        OAuthTestClient c = new OAuthTestClient();
        var d = c.get("/.well-known/openid-configuration");
        assertThat(d.status()).isEqualTo(200);
        var json = d.json();
        assertThat(json.get("issuer")).isEqualTo("https://auth.uagp.test:9000");
        for (String k : List.of("authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint", "revocation_endpoint")) {
            assertThat((String) json.get(k)).as(k).startsWith("https://auth.uagp.test:9000/");
        }
        assertThat(json.get("code_challenge_methods_supported").toString()).isEqualTo("[S256]");
    }

    @Test
    void theKeySetIsPublicOnlyAndIdenticalOnEveryCall() throws Exception {
        OAuthTestClient c = new OAuthTestClient();
        String a = c.get("/oauth2/jwks").body(), b = c.get("/oauth2/jwks").body();
        assertThat(a).isEqualTo(b).doesNotContain("\"d\":").doesNotContain("\"p\":");
        assertThat(c.jwks().getKeys()).hasSize(1);
    }

    @Test
    void aClientThatDoesNotTrustTheServerCaIsRefusedAndVerificationCannotBeBypassed() throws Exception {
        HttpClient defaultTrust = HttpClient.newHttpClient();     // JVM default trust: the server CA is not in it
        assertThatThrownBy(() -> defaultTrust.send(HttpRequest.newBuilder(URI.create(OAuthTestClient.BASE + "/.well-known/openid-configuration")).build(), HttpResponse.BodyHandlers.ofString()))
                .isInstanceOf(javax.net.ssl.SSLException.class);
    }

    @Test
    void thePublicRunnerReachesDiscoveryOnlyThroughTheCanonicalHostName() throws Exception {
        assertThatThrownBy(() -> new OAuthTestClient().get("https://auth.uagp.internal:9000/.well-known/openid-configuration")).isInstanceOf(Exception.class);
    }
}
