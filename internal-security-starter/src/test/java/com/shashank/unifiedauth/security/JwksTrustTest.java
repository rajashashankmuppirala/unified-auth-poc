package com.shashank.unifiedauth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.jwk.JWKSet;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Map;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.restclient.RestTemplateBuilder;
import org.springframework.boot.ssl.DefaultSslBundleRegistry;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslStoreBundle;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

/** T060: public keys are fetched through the configured SSL bundle. A key server whose certificate is not trusted yields no keys and every request fails closed. */
class JwksTrustTest {

    HttpsServer server;

    @AfterEach void stop() { if (server != null) server.stop(0); }

    TestCerts.Pair serve(TestKeys keys, String dn) throws Exception {
        TestCerts.Pair cert = TestCerts.make(dn, "localhost");
        KeyStore ks = KeyStore.getInstance("PKCS12"); ks.load(null, null);
        ks.setKeyEntry("k", cert.keys().getPrivate(), "pw".toCharArray(), new java.security.cert.Certificate[] {cert.cert()});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()); kmf.init(ks, "pw".toCharArray());
        SSLContext ctx = SSLContext.getInstance("TLS"); ctx.init(kmf.getKeyManagers(), null, null);
        server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(ctx));
        byte[] body = new JWKSet(keys.key.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
        server.createContext("/jwks", ex -> { ex.getResponseHeaders().add("Content-Type", "application/json"); ex.sendResponseHeaders(200, body.length); ex.getResponseBody().write(body); ex.close(); });
        server.start();
        return cert;
    }

    JwtDecoder decoderTrusting(TestKeys keys, X509Certificate trusted) throws Exception {
        KeyStore trust = KeyStore.getInstance("PKCS12"); trust.load(null, null);
        trust.setCertificateEntry("server-ca", trusted);
        DefaultSslBundleRegistry registry = new DefaultSslBundleRegistry();
        registry.registerBundle("keyserver", SslBundle.of(SslStoreBundle.of(null, null, trust)));
        var props = new PlatformSecurityProperties(PlatformSecurityProperties.Role.SERVICE, "keyserver", TestKeys.ISSUER, "https://localhost:" + server.getAddress().getPort() + "/jwks", "service-a",
                List.of("api-gateway"), false, java.time.Duration.ofSeconds(30), List.of("project:read"), Map.of("api-gateway", "CN=api-gateway,OU=workload,O=uagp"));
        return new PlatformSecurityConfig().platformJwtDecoder(props, registry, new RestTemplateBuilder());
    }

    @Test
    void aKeyServerWhoseCertificateIsTrustedProvidesTheKeys() throws Exception {
        TestKeys keys = new TestKeys();
        TestCerts.Pair cert = serve(keys, "O=uagp,CN=localhost");
        assertThat(decoderTrusting(keys, cert.cert()).decode(keys.sign(keys.good().build())).getAudience()).containsExactly("service-a");
    }

    @Test
    void aKeyServerWhoseCertificateIsNotTrustedProvidesNothingAndEveryRequestFailsClosed() throws Exception {
        TestKeys keys = new TestKeys();
        serve(keys, "O=uagp,CN=localhost");
        X509Certificate someoneElse = TestCerts.make("O=other,CN=other-ca", null).cert();
        JwtDecoder decoder = decoderTrusting(keys, someoneElse);
        assertThatThrownBy(() -> decoder.decode(keys.sign(keys.good().build()))).isInstanceOf(JwtException.class);
    }
}
