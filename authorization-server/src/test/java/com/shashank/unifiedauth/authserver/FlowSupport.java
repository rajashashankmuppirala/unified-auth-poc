package com.shashank.unifiedauth.authserver;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.ObjectMapper;

/** Real-flow helpers for in-process tests: sign-in, PKCE, tokens, listener marking, workload certificates. No token is mocked. */
final class FlowSupport {

    static final String REDIRECT = "https://app-a.uagp.test:8443/callback";
    static final ObjectMapper JSON = new ObjectMapper();
    private final MockMvc mvc;

    FlowSupport(MockMvc mvc) { this.mvc = mvc; }

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(String s) throws Exception { return JSON.readValue(s, Map.class); }

    static String b64(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }
    static String verifier() { byte[] b = new byte[32]; new SecureRandom().nextBytes(b); return b64(b); }
    static String challenge(String v) throws Exception { return b64(MessageDigest.getInstance("SHA-256").digest(v.getBytes(StandardCharsets.US_ASCII))); }
    static String basic(String id, String secret) { return "Basic " + Base64.getEncoder().encodeToString((id + ":" + secret).getBytes(StandardCharsets.UTF_8)); }

    /** a request that arrived on the private listener, optionally presenting a workload certificate */
    static RequestPostProcessor privateListener(X509Certificate cert) {
        return req -> {
            req.setLocalPort(9443);
            req.setSecure(true);
            req.setScheme("https");
            if (cert != null) req.setAttribute("jakarta.servlet.request.X509Certificate", chain(cert));
            return req;
        };
    }

    static RequestPostProcessor publicListener(X509Certificate cert) {
        return req -> {
            req.setLocalPort(9000);
            req.setSecure(true);
            req.setScheme("https");
            if (cert != null) req.setAttribute("jakarta.servlet.request.X509Certificate", chain(cert));
            return req;
        };
    }

    private static KeyPair caKeys;
    private static X500Name caName;
    private static X509Certificate caCert;

    /** leaf then CA, as a real TLS client presents it; a chain of length 1 is classified as self-signed by the framework */
    private static X509Certificate[] chain(X509Certificate leaf) { return new X509Certificate[] {leaf, caCert}; }

    /**
     * A certificate with subject "CN=&lt;id&gt;,OU=workload,O=uagp" signed by a throwaway test CA. It must be CA-signed: the framework treats a
     * self-signed certificate as self_signed_tls_client_auth, which the registered clients do not use. Chain trust is the connector's job (spike 1).
     */
    static synchronized X509Certificate workloadCertificate(String clientId) throws Exception {
        if (caKeys == null) {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048);
            caKeys = g.generateKeyPair();
            caName = new X500Name("O=uagp,CN=test-workload-ca");
            Date f = new Date(System.currentTimeMillis() - 60_000L), t = new Date(System.currentTimeMillis() + 86_400_000L);
            caCert = new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(caName, BigInteger.ONE, f, t, caName, caKeys.getPublic()).build(new JcaContentSignerBuilder("SHA256withRSA").build(caKeys.getPrivate())));
        }
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048);
        KeyPair kp = g.generateKeyPair();
        // BouncyCastle encodes the text in the opposite order from keytool; this yields "CN=<id>,OU=workload,O=uagp" from getName(), like the real certificates
        X500Name subject = new X500Name("O=uagp,OU=workload,CN=" + clientId);
        Date from = new Date(System.currentTimeMillis() - 60_000L), to = new Date(System.currentTimeMillis() + 86_400_000L);
        return new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(caName, new BigInteger(64, new SecureRandom()), from, to, subject, kp.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withRSA").build(caKeys.getPrivate())));
    }

    MockHttpSession login(String user, String password) throws Exception {
        MvcResult r = mvc.perform(post("/login").param("username", user).param("password", password).with(csrf())).andReturn();
        assertThat(r.getResponse().getRedirectedUrl()).as("login of %s", user).doesNotContain("error");
        return (MockHttpSession) r.getRequest().getSession(false);
    }

    /** a real external access token, obtained through the real PKCE flow */
    Map<String, Object> pkceTokens(String user, String password, String scope) throws Exception {
        MockHttpSession s = login(user, password);
        String v = verifier();
        UriComponentsBuilder b = UriComponentsBuilder.fromPath("/oauth2/authorize").queryParam("response_type", "code").queryParam("client_id", "spa-app-a")
                .queryParam("redirect_uri", REDIRECT).queryParam("scope", scope).queryParam("state", "st").queryParam("nonce", "nn")
                .queryParam("code_challenge", challenge(v)).queryParam("code_challenge_method", "S256");
        String redirect = mvc.perform(get(URI.create(b.build().encode().toUriString())).session(s)).andReturn().getResponse().getRedirectedUrl();
        String code = UriComponentsBuilder.fromUri(URI.create(redirect)).build().getQueryParams().getFirst("code");
        MvcResult t = mvc.perform(post("/oauth2/token").param("grant_type", "authorization_code").param("client_id", "spa-app-a").param("redirect_uri", REDIRECT)
                .param("code", code).param("code_verifier", v)).andReturn();
        assertThat(t.getResponse().getStatus()).as(t.getResponse().getContentAsString()).isEqualTo(200);
        return map(t.getResponse().getContentAsString());
    }

    String accessToken(String user, String password, String scope) throws Exception { return (String) pkceTokens(user, password, scope).get("access_token"); }

    String machineToken() throws Exception {
        MvcResult r = mvc.perform(post("/oauth2/token").header(HttpHeaders.AUTHORIZATION, basic("external-automation-client", "test-only-automation-secret"))
                .param("grant_type", "client_credentials").param("scope", "report:read")).andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        return (String) map(r.getResponse().getContentAsString()).get("access_token");
    }
}
