package com.shashank.unifiedauth.tests.mtls;

import com.nimbusds.jwt.JWTClaimsSet;
import com.shashank.unifiedauth.tests.support.Exchange;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import com.shashank.unifiedauth.tests.support.OAuthTestClient.Response;
import com.shashank.unifiedauth.tests.support.TokenInspector;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Collections;
import java.util.Map;

/** Helpers for the certificate-binding cases (Phase 6, RFC 8705). Real keystores, real tokens; the mode (unbound or bound) is discovered, never assumed. */
final class BindingSupport {
    static final String TOMCAT = "https://tomcat.uagp.internal:8443";
    static final String USER_SCOPES = "openid project:read project:write report:read report:generate pat:manage";

    private BindingSupport() { }

    /** the x5t#S256 thumbprint of the certificate that goes with the key in /certs/&lt;p12&gt; */
    static String thumbprint(String p12) throws Exception {
        char[] pw = OAuthTestClient.env("KEYSTORE_PASSWORD").toCharArray();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(Path.of("/certs/" + p12))) { ks.load(in, pw); }
        for (String alias : Collections.list(ks.aliases())) {
            if (ks.isKeyEntry(alias)) {
                X509Certificate leaf = (X509Certificate) ks.getCertificateChain(alias)[0];
                return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded()));
            }
        }
        throw new IllegalStateException("no key entry in " + p12);
    }

    static JWTClaimsSet claims(String token) throws Exception { return TokenInspector.of(token).verifiedWith(new OAuthTestClient().jwks()).claims(); }

    static String cnf(String token) throws Exception {
        Map<String, Object> cnf = claims(token).getJSONObjectClaim("cnf");
        return cnf == null ? null : (String) cnf.get("x5t#S256");
    }

    /** an internal token for {@code audience}, obtained by presenting the certificate in {@code p12} to the private listener as the Gateway does */
    static String internalToken(String p12, String external, String audience, String scope) throws Exception {
        Response r = Exchange.exchange(Exchange.as(p12), "api-gateway", external, audience, scope);
        if (r.status() != 200) throw new AssertionError("exchange with " + p12 + " failed: " + r.status() + " " + r.json().get("error"));
        return (String) r.json().get("access_token");
    }

    /** true when the Authorization Server currently issues certificate-bound tokens */
    static boolean bound(String external) throws Exception { return cnf(internalToken("api-gateway.p12", external, "service-a", "project:read")) != null; }

    static HttpResponse<String> call(String p12, String method, String path, String token) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(TOMCAT + path));
        if (token != null) b.header("Authorization", "Bearer " + token);
        b.method(method, HttpRequest.BodyPublishers.noBody());
        return Exchange.tomcatClient(p12).send(b.build(), HttpResponse.BodyHandlers.ofString());
    }
}
