package com.shashank.unifiedauth.authserver.keys;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.shashank.unifiedauth.authserver.config.UagpProperties;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * The only holder of a private signing key (SEC-001, T033). The RSA 2048 key is generated once into a PKCS#12 file
 * (owner-only permissions) and reused across restarts, so the {@code kid}, derived from the key's thumbprint, is stable.
 * The private key is never logged and the published JWK set contains only the public key.
 */
@Component
public class SigningKeyStore {

    private static final Logger log = LoggerFactory.getLogger(SigningKeyStore.class);
    static final String ALIAS = "signing";

    private final RSAKey key;

    public SigningKeyStore(UagpProperties props) {
        String file = props.keys().file();
        String password = props.keys().password();
        if (file == null || file.isBlank()) throw new IllegalStateException("uagp.keys.file is not set");
        if (password == null || password.isBlank()) throw new IllegalStateException("uagp.keys.password is not set");
        this.key = loadOrCreate(Path.of(file), password.toCharArray());
        log.info("Signing key ready: kid={} (file {})", key.getKeyID(), file);
    }

    /** private key included: only for the token generator inside this process */
    public RSAKey rsaKey() {
        return key;
    }

    public JWKSource<SecurityContext> jwkSource() {
        return new ImmutableJWKSet<>(new JWKSet(key));
    }

    /** what the JWKS endpoint serves */
    public JWKSet publicJwkSet() {
        return new JWKSet(key).toPublicJWKSet();
    }

    private static RSAKey loadOrCreate(Path file, char[] password) {
        try {
            if (!Files.exists(file)) create(file, password);
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(file)) {
                ks.load(in, password);    // wrong password fails closed here
            }
            PrivateKey priv = (PrivateKey) ks.getKey(ALIAS, password);
            RSAPublicKey pub = (RSAPublicKey) ks.getCertificate(ALIAS).getPublicKey();
            RSAKey base = new RSAKey.Builder(pub).privateKey((RSAPrivateKey) priv).keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.RS256).build();
            return new RSAKey.Builder(base).keyID(base.computeThumbprint().toString()).build();
        } catch (Exception e) {
            throw new IllegalStateException("Cannot load the signing key from " + file + ": " + e.getClass().getSimpleName(), e);
        }
    }

    private static void create(Path file, char[] password) throws Exception {
        Path dir = file.toAbsolutePath().getParent();
        Files.createDirectories(dir);
        try { Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------")); } catch (UnsupportedOperationException | java.io.IOException ignored) { }
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048, new SecureRandom());
        KeyPair kp = g.generateKeyPair();
        X500Name name = new X500Name("CN=UAGP Authorization Server signing key,O=uagp");
        Date from = new Date(System.currentTimeMillis() - 60_000L), to = new Date(System.currentTimeMillis() + 3650L * 86_400_000L);
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(name, new BigInteger(64, new SecureRandom()), from, to, name, kp.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate())));
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry(ALIAS, kp.getPrivate(), password, new java.security.cert.Certificate[] {cert});
        Path tmp = Files.createTempFile(dir, "signing", ".tmp");
        try (OutputStream out = Files.newOutputStream(tmp)) { ks.store(out, password); }
        try { Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------")); } catch (UnsupportedOperationException ignored) { }
        Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }
}
