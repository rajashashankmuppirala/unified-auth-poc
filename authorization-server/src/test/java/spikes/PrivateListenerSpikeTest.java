package spikes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SPIKE 1 (throwaway, T023): second Tomcat connector with a client-certificate requirement on the Authorization
 * Server, tls_client_auth success, and the PUBLIC issuer in tokens issued over the private port.
 * Needs: KEYSTORE_PASSWORD in the environment and generated certificates; skipped otherwise.
 */
@SpringBootTest(classes = SpikeServerConfig.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.ssl.key-store=file:../infrastructure/certificates/out/auth/public.p12",
        "server.ssl.key-store-password=${KEYSTORE_PASSWORD}",
        "server.ssl.key-store-type=PKCS12",
        "server.ssl.key-alias=auth-public",
        "spring.main.banner-mode=off"})
class PrivateListenerSpikeTest {

    @Autowired ServletWebServerApplicationContext web;

    @BeforeAll
    static void needCertificates() { assumeTrue(SpikeSupport.certificatesAvailable(), "certificates or KEYSTORE_PASSWORD missing"); }

    String pub() { return "https://auth.uagp.test:" + web.getWebServer().getPort(); }
    String priv() { return "https://auth.uagp.internal:" + SpikeServerConfig.PRIVATE.get().getLocalPort(); }
    static final String CC = "grant_type=client_credentials&client_id=api-gateway&scope=spike";

    @Test
    void privatePortAcceptsAWorkloadCertificateAndIssuesATokenWithThePublicIssuer() throws Exception {
        HttpResponse<String> r = SpikeSupport.form(SpikeSupport.client("tests/api-gateway.p12", null), priv() + "/oauth2/token", CC);
        assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
        var claims = SpikeSupport.claims(SpikeSupport.field(r.body(), "access_token"));
        assertThat(claims.getIssuer()).isEqualTo("https://auth.uagp.test:9000");
        assertThat(claims.getSubject()).isEqualTo("api-gateway");
        System.out.println("SPIKE1 private port issued token iss=" + claims.getIssuer());
    }

    @Test
    void publicPortNeverAsksForACertificateAndCannotAuthenticateATlsClientAuthClient() throws Exception {
        SpikeSupport.CountingKeyManager[] km = new SpikeSupport.CountingKeyManager[1];
        HttpResponse<String> r = SpikeSupport.form(SpikeSupport.client("tests/api-gateway.p12", km), pub() + "/oauth2/token", CC);
        assertThat(km[0].asked.get()).as("times the server requested a client certificate on the PUBLIC port").isZero();
        assertThat(r.statusCode()).isEqualTo(401);
        assertThat(r.body()).as("no token on the public port").doesNotContain("access_token");
        SpikeSupport.CountingKeyManager[] km2 = new SpikeSupport.CountingKeyManager[1];
        SpikeSupport.form(SpikeSupport.client("tests/api-gateway.p12", km2), priv() + "/oauth2/token", CC);
        assertThat(km2[0].asked.get()).as("times the server requested a client certificate on the PRIVATE port").isGreaterThan(0);
        System.out.println("SPIKE1 public: certificate requests=" + km[0].asked.get() + " status=" + r.statusCode() + "; private: certificate requests=" + km2[0].asked.get());
    }

    @Test
    void privatePortRefusesMissingAndUntrustedCertificatesAtTheHandshake() throws Exception {
        HttpClient none = SpikeSupport.client(null, null);
        assertThatThrownBy(() -> SpikeSupport.form(none, priv() + "/oauth2/token", CC)).isInstanceOf(java.io.IOException.class);
        HttpClient rogue = SpikeSupport.client("tests/rogue.p12", null);
        assertThatThrownBy(() -> SpikeSupport.form(rogue, priv() + "/oauth2/token", CC)).isInstanceOf(java.io.IOException.class);
        HttpClient expired = SpikeSupport.client("tests/expired.p12", null);
        assertThatThrownBy(() -> SpikeSupport.form(expired, priv() + "/oauth2/token", CC)).isInstanceOf(java.io.IOException.class);
    }

    @Test
    void aTrustedButUnregisteredWorkloadIsRefusedByClientAuthentication() throws Exception {
        HttpClient intruder = SpikeSupport.client("tests/intruder.p12", null);
        HttpResponse<String> asGateway = SpikeSupport.form(intruder, priv() + "/oauth2/token", CC);   // right client_id, wrong certificate identity
        assertThat(asGateway.statusCode()).isEqualTo(401);
        HttpResponse<String> asItself = SpikeSupport.form(intruder, priv() + "/oauth2/token", "grant_type=client_credentials&client_id=intruder&scope=spike");
        assertThat(asItself.statusCode()).isEqualTo(401);
        System.out.println("SPIKE1 intruder (trusted CA, unregistered): " + asGateway.statusCode() + " / " + asItself.statusCode());
    }

    @Test
    void anotherKeyPairWithTheSameSubjectDnIsAccepted() throws Exception {
        HttpResponse<String> r = SpikeSupport.form(SpikeSupport.client("tests/api-gateway-2.p12", null), priv() + "/oauth2/token", CC);
        assertThat(r.statusCode()).as("unbound mode identifies the workload by DN").isEqualTo(200);
    }
}
