package com.shashank.unifiedauth.tests.support;

import java.io.InputStream;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/** Trusts the test Gateway CA certificate and keeps hostname verification enabled. */
public final class HttpClients {
    private HttpClients() { }

    public static Certificate gatewayCaCertificate() throws Exception {
        try (InputStream in = Files.newInputStream(Path.of("/edge-ca.pem"))) {
            return CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }

    public static HttpClient client() {
        try {
            KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
            trust.load(null, null);
            trust.setCertificateEntry("gateway", gatewayCaCertificate());
            var manager = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            manager.init(trust);
            SSLContext tls = SSLContext.getInstance("TLS");
            tls.init(null, manager.getTrustManagers(), null);
            return HttpClient.newBuilder().sslContext(tls).followRedirects(HttpClient.Redirect.NEVER)
                    .cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL)).build();
        } catch (Exception e) {
            throw new IllegalStateException("Cannot load the Gateway CA certificate for the test runner", e);
        }
    }
}
