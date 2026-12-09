package com.shashank.unifiedauth.projects;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.shashank.unifiedauth.security.InternalTokenValidators;
import com.shashank.unifiedauth.security.PlatformSecurityProperties;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/** Real-signature test tokens and workload certificates for service tests. The service's own validators and caller check run unchanged. */
final class TestSupport {

    static final String ISSUER = "https://auth.uagp.test:9000";
    static final String ALICE = "usr_00000000-0000-0000-0000-000000000001";
    static final String BOB = "usr_00000000-0000-0000-0000-000000000002";
    static final String CAROL = "usr_00000000-0000-0000-0000-000000000004";
    static final RSAKey KEY;
    static final KeyPair CA;
    static X509Certificate caCert;

    static {
        try {
            KEY = new RSAKeyGenerator(2048).keyID("test").generate();
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048);
            CA = g.generateKeyPair();
            Path dir = Path.of("target/test-certs"); Files.createDirectories(dir);
            KeyStore ks = KeyStore.getInstance("PKCS12"); ks.load(null, null);       // the services' real configuration points the key-server bundle at this file
            X500Name caName = new X500Name("O=uagp,CN=test-ca");
            caCert = new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(caName, BigInteger.ONE, new Date(System.currentTimeMillis() - 60_000L), new Date(System.currentTimeMillis() + 86_400_000L), caName, CA.getPublic())
                    .build(new JcaContentSignerBuilder("SHA256withRSA").build(CA.getPrivate())));
            ks.setCertificateEntry("ca", caCert);
            try (OutputStream out = Files.newOutputStream(dir.resolve("truststore-server-ca.p12"))) { ks.store(out, "test-only".toCharArray()); }
            KeyStore empty = KeyStore.getInstance("PKCS12"); empty.load(null, null);         // the outbound "workload" bundle needs a key store file; tests never call out over TLS
            try (OutputStream out = Files.newOutputStream(dir.resolve("client-service-a.p12"))) { empty.store(out, "test-only".toCharArray()); }
            System.setProperty("UAGP_CERTS_DIR", dir.toAbsolutePath().toString());
            System.setProperty("KEYSTORE_PASSWORD", "test-only");
        } catch (Exception e) { throw new ExceptionInInitializerError(e); }
    }

    private TestSupport() { }

    @TestConfiguration
    static class Keys {
        static { Object forceOuterInitialization = TestSupport.KEY; }       // the certificate directory must exist before any SSL bundle is built, whatever the test order
        @Bean
        JwtDecoder jwtDecoder(PlatformSecurityProperties props) throws Exception {
            NimbusJwtDecoder d = NimbusJwtDecoder.withPublicKey(KEY.toRSAPublicKey()).signatureAlgorithm(SignatureAlgorithm.RS256).validateType(false).build();
            d.setJwtValidator(InternalTokenValidators.forService(props));      // the service's real validators
            return d;
        }
    }

    static X509Certificate workload(String clientId) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048);
        KeyPair kp = g.generateKeyPair();
        return new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(new X500Name("O=uagp,CN=test-ca"), new BigInteger(64, new SecureRandom()), new Date(System.currentTimeMillis() - 60_000L),
                new Date(System.currentTimeMillis() + 86_400_000L), new X500Name("O=uagp,OU=workload,CN=" + clientId), kp.getPublic()).build(new JcaContentSignerBuilder("SHA256withRSA").build(CA.getPrivate())));
    }

    /** the connection certificate, as Tomcat exposes it after a successful handshake */
    static RequestPostProcessor from(String workloadId) {
        try {
            X509Certificate cert = workload(workloadId);
            return req -> { req.setAttribute("jakarta.servlet.request.X509Certificate", new X509Certificate[] {cert, caCert}); return req; };
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    static final RequestPostProcessor GATEWAY = from("api-gateway");

    static JWTClaimsSet.Builder claims(String audience, String subject, boolean machine, List<String> scopes, List<String> roles) {
        Instant now = Instant.now();
        JWTClaimsSet.Builder b = new JWTClaimsSet.Builder().issuer(ISSUER).subject(subject).audience(audience).issueTime(Date.from(now)).notBeforeTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(120))).jwtID(UUID.randomUUID().toString()).claim("client_id", "api-gateway").claim("scope", scopes).claim("token_use", "internal")
                .claim("principal_type", machine ? "machine" : "user").claim("origin_client_id", machine ? subject : "spa-app-a").claim("source_type", "oauth").claim("source_ref", "auth-1")
                .claim("auth_method", machine ? "client_credentials" : "interactive").claim("act", Map.of("sub", "api-gateway"));
        if (!machine) b.claim("roles", roles);
        return b;
    }

    static String sign(JWTClaimsSet claims) throws Exception { return sign(claims, "at+jwt"); }

    static String sign(JWTClaimsSet claims, String typ) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("test").type(typ == null ? null : new JOSEObjectType(typ)).build(), claims);
        jwt.sign(new RSASSASigner(KEY));
        return jwt.serialize();
    }

    static String user(String id, List<String> scopes, String... roles) throws Exception { return sign(claims("service-a", id, false, scopes, List.of(roles)).build()); }
    static String machine(List<String> scopes) throws Exception { return sign(claims("service-a", "external-automation-client", true, scopes, List.of()).build()); }
}
