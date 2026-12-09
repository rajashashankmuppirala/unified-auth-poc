package spikes;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.io.InputStream;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;

/** Shared helpers for the Phase 0 spikes: certificates from infrastructure/certificates/out, TLS clients, JWT decoding. */
final class SpikeSupport {
    static final Path OUT = Path.of("../infrastructure/certificates/out");
    static final String PW = System.getenv("KEYSTORE_PASSWORD");

    private SpikeSupport() { }

    static boolean certificatesAvailable() {
        return PW != null && !PW.isBlank() && Files.exists(OUT.resolve("auth/private.p12")) && Files.exists(OUT.resolve("tests/api-gateway.p12"));
    }

    static KeyStore load(String rel) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(OUT.resolve(rel))) { ks.load(in, PW.toCharArray()); }
        return ks;
    }

    /** Wraps a key manager and counts how often the TLS stack asked it for a client certificate (i.e. the server sent a CertificateRequest). */
    static final class CountingKeyManager extends X509ExtendedKeyManager {
        final X509ExtendedKeyManager delegate; final AtomicInteger asked = new AtomicInteger();
        CountingKeyManager(X509ExtendedKeyManager d) { this.delegate = d; }
        @Override public String chooseClientAlias(String[] k, Principal[] i, Socket s) { asked.incrementAndGet(); return delegate.chooseClientAlias(k, i, s); }
        @Override public String chooseEngineClientAlias(String[] k, Principal[] i, javax.net.ssl.SSLEngine e) { asked.incrementAndGet(); return delegate.chooseEngineClientAlias(k, i, e); }
        @Override public String[] getClientAliases(String k, Principal[] i) { return delegate.getClientAliases(k, i); }
        @Override public String[] getServerAliases(String k, Principal[] i) { return delegate.getServerAliases(k, i); }
        @Override public String chooseServerAlias(String k, Principal[] i, Socket s) { return delegate.chooseServerAlias(k, i, s); }
        @Override public X509Certificate[] getCertificateChain(String a) { return delegate.getCertificateChain(a); }
        @Override public PrivateKey getPrivateKey(String a) { return delegate.getPrivateKey(a); }
    }

    /** @param clientStore keystore under OUT to present as client identity, or null for none */
    static HttpClient client(String clientStore, CountingKeyManager[] holder) throws Exception {
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(load("tests/truststore-server-ca.p12"));
        KeyManager[] kms = null;
        if (clientStore != null) {
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(load(clientStore), PW.toCharArray());
            CountingKeyManager c = new CountingKeyManager((X509ExtendedKeyManager) kmf.getKeyManagers()[0]);
            if (holder != null) holder[0] = c;
            kms = new KeyManager[] {c};
        }
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kms, tmf.getTrustManagers(), null);
        return HttpClient.newBuilder().sslContext(ctx).build();   // default endpoint identification (hostname verification) stays ON
    }

    static HttpResponse<String> form(HttpClient c, String url, String body) throws Exception {
        return c.send(HttpRequest.newBuilder(URI.create(url)).header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8)).build(), HttpResponse.BodyHandlers.ofString());
    }

    static String field(String json, String name) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"" + name + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    static JWTClaimsSet claims(String jwt) throws Exception { return SignedJWT.parse(jwt).getJWTClaimsSet(); }

    static String thumbprint(String store, String alias) throws Exception {
        X509Certificate c = (X509Certificate) load(store).getCertificate(alias);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(c.getEncoded()));
    }
}
