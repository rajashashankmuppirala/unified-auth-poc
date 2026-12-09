package com.shashank.unifiedauth.authserver.keys;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.shashank.unifiedauth.authserver.config.UagpProperties;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import org.springframework.stereotype.Component;

/** Persists the local JWT signing key as a private JWK. The discovery endpoint publishes its public part. */
@Component
public class SigningKeyStore {

    private final RSAKey key;

    public SigningKeyStore(UagpProperties props) {
        String file = props.keys().file();
        if (file == null || file.isBlank()) throw new IllegalStateException("uagp.keys.file is not set");
        Path path = Path.of(file).toAbsolutePath();
        try {
            if (Files.notExists(path)) create(path);
            key = RSAKey.parse(Files.readString(path));
            if (!key.isPrivate() || !JWSAlgorithm.RS256.equals(key.getAlgorithm()) || key.getKeyID() == null) {
                throw new IllegalStateException("Invalid private signing JWK");
            }
        } catch (Exception e) {
            throw new IllegalStateException("Cannot load the signing key from " + path, e);
        }
    }

    private static void create(Path path) throws Exception {
        Path directory = path.getParent();
        Files.createDirectories(directory);
        RSAKey generated = new RSAKeyGenerator(2048).keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256).keyIDFromThumbprint(true).generate();
        Path temporary = Files.createTempFile(directory, "signing-", ".tmp",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try {
            Files.writeString(temporary, generated.toJSONString());
            Files.move(temporary, path, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    public RSAKey rsaKey() {
        return key;
    }

    public JWKSource<SecurityContext> jwkSource() {
        return new ImmutableJWKSet<>(new JWKSet(key));
    }

    public JWKSet publicJwkSet() {
        return new JWKSet(key.toPublicJWK());
    }
}
