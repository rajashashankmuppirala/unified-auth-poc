package com.shashank.unifiedauth.authserver.keys;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.jwk.RSAKey;
import com.shashank.unifiedauth.authserver.config.UagpProperties;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SigningKeyStoreTest {
    @TempDir Path directory;

    private UagpProperties properties(Path key) {
        return new UagpProperties(null, Map.of(), new UagpProperties.Keys(key.toString()), null, null, null);
    }

    @Test
    void persistsTheSamePrivateKeyWithoutPublishingIt() throws Exception {
        Path file = directory.resolve("keys/signing.jwk");
        SigningKeyStore first = new SigningKeyStore(properties(file));
        SigningKeyStore second = new SigningKeyStore(properties(file));
        assertThat(second.rsaKey()).isEqualTo(first.rsaKey());
        assertThat(RSAKey.parse(Files.readString(file)).isPrivate()).isTrue();
        assertThat(first.publicJwkSet().getKeys()).containsExactly(first.rsaKey().toPublicJWK());
        assertThat(Files.getPosixFilePermissions(file)).isEqualTo(PosixFilePermissions.fromString("rw-------"));
    }

    @Test
    void invalidStoredKeyFailsStartup() throws Exception {
        Path file = Files.writeString(directory.resolve("signing.jwk"), "invalid");
        assertThatThrownBy(() -> new SigningKeyStore(properties(file)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("Cannot load the signing key");
    }
}
