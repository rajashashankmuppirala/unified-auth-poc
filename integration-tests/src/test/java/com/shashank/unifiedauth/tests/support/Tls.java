package com.shashank.unifiedauth.tests.support;

import java.io.InputStream;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/** HTTP clients that trust only the server CA from the runner's truststore. Certificate and hostname verification is never disabled. */
public final class Tls {

    private Tls() { }

    public static SSLContext serverCaContext() {
        try {
            String path = System.getenv().getOrDefault("TRUSTSTORE", "/certs/truststore-server-ca.p12");
            String password = System.getenv("KEYSTORE_PASSWORD");
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(Path.of(path))) { ks.load(in, password == null ? null : password.toCharArray()); }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ks);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, tmf.getTrustManagers(), null);
            return ctx;
        } catch (Exception e) {
            throw new IllegalStateException("Cannot build the server-CA trust context: " + e.getClass().getSimpleName(), e);
        }
    }

    /** a client that also presents a workload certificate from a PKCS#12 file in the runner's /certs (password: KEYSTORE_PASSWORD) */
    public static HttpClient clientWithCertificate(String p12File) {
        try {
            char[] password = System.getenv("KEYSTORE_PASSWORD").toCharArray();
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(Path.of("/certs/" + p12File))) { ks.load(in, password); }
            javax.net.ssl.KeyManagerFactory kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, password);
            String path = System.getenv().getOrDefault("TRUSTSTORE", "/certs/truststore-server-ca.p12");
            KeyStore trust = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(Path.of(path))) { trust.load(in, password); }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trust);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);       // server verification stays on; only the CLIENT identity is added
            return HttpClient.newBuilder().sslContext(ctx).followRedirects(HttpClient.Redirect.NEVER).build();
        } catch (Exception e) {
            throw new IllegalStateException("Cannot build a client with certificate " + p12File + ": " + e.getClass().getSimpleName(), e);
        }
    }

    /** never follows redirects (tests inspect each hop); keeps cookies per client instance */
    public static HttpClient client() {
        return HttpClient.newBuilder().sslContext(serverCaContext()).followRedirects(HttpClient.Redirect.NEVER)
                .cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL)).build();
    }
}
