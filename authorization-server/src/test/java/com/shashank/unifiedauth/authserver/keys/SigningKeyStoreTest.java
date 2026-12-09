package com.shashank.unifiedauth.authserver.keys;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.jwk.RSAKey;
import com.shashank.unifiedauth.authserver.config.UagpProperties;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

@ExtendWith(OutputCaptureExtension.class)
class SigningKeyStoreTest {

    @TempDir Path dir;

    UagpProperties props(Path file, String password) {
        return new UagpProperties(null, Map.of(), new UagpProperties.Keys(file.toString(), password), null, null, null, null);
    }

    @Test
    void theKeySurvivesARestartWithTheSameKid() throws Exception {
        Path file = dir.resolve("keys/signing.p12");
        SigningKeyStore first = new SigningKeyStore(props(file, "test-only-pw"));
        SigningKeyStore second = new SigningKeyStore(props(file, "test-only-pw"));
        assertThat(second.rsaKey().getKeyID()).isEqualTo(first.rsaKey().getKeyID()).isNotBlank();
        assertThat(second.rsaKey().toRSAPublicKey()).isEqualTo(first.rsaKey().toRSAPublicKey());
        assertThat(first.rsaKey().size()).isEqualTo(2048);
        assertThat(first.rsaKey().getAlgorithm().getName()).isEqualTo("RS256");
    }

    @Test
    void theFileIsCreatedWithOwnerOnlyPermissions() throws Exception {
        Path file = dir.resolve("keys/signing.p12");
        new SigningKeyStore(props(file, "test-only-pw"));
        assertThat(Files.exists(file)).isTrue();
        assertThat(Files.getPosixFilePermissions(file)).containsExactlyInAnyOrder(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
        assertThat(Files.getPosixFilePermissions(file.getParent())).containsExactlyInAnyOrder(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE);
    }

    @Test
    void jwksExposesOnlyThePublicKey() throws Exception {
        SigningKeyStore store = new SigningKeyStore(props(dir.resolve("signing.p12"), "test-only-pw"));
        String json = store.publicJwkSet().toString(true);
        assertThat(json).contains("\"kty\":\"RSA\"", "\"n\":", "\"e\":", "\"use\":\"sig\"", "\"alg\":\"RS256\"", "\"kid\":");
        for (String privateMember : new String[] {"\"d\":", "\"p\":", "\"q\":", "\"dp\":", "\"dq\":", "\"qi\":"}) assertThat(json).doesNotContain(privateMember);
        assertThat(store.publicJwkSet().getKeys().get(0).isPrivate()).isFalse();
    }

    @Test
    void thePrivateKeyAndPasswordNeverReachTheLog(CapturedOutput output) throws Exception {
        SigningKeyStore store = new SigningKeyStore(props(dir.resolve("signing.p12"), "test-only-secret-pw-12345"));
        RSAKey k = store.rsaKey();
        assertThat(output.getAll()).doesNotContain(k.getPrivateExponent().toString()).doesNotContain("test-only-secret-pw-12345").doesNotContain(k.getModulus().toString());
        assertThat(output.getAll()).contains("kid=" + k.getKeyID());
    }

    @Test
    void aWrongPasswordFailsClosedAndDoesNotRegenerateTheKey() throws Exception {
        Path file = dir.resolve("signing.p12");
        new SigningKeyStore(props(file, "test-only-pw"));
        byte[] before = Files.readAllBytes(file);
        assertThatThrownBy(() -> new SigningKeyStore(props(file, "wrong-password"))).isInstanceOf(IllegalStateException.class);
        assertThat(Files.readAllBytes(file)).isEqualTo(before);
    }

    @Test
    void missingConfigurationStopsStartup() {
        assertThatThrownBy(() -> new SigningKeyStore(props(dir.resolve("s.p12"), ""))).isInstanceOf(IllegalStateException.class).hasMessageContaining("password");
    }
}
