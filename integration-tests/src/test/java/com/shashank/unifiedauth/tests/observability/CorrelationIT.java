package com.shashank.unifiedauth.tests.observability;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Gateway;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * T093 (AC-055, FR-049). The runner cannot read container logs, so this test drives the requests and records the identifiers; scripts/test-correlation.sh then
 * searches the Gateway, Authorization Server and Tomcat logs for them. Run only through that script (group "correlation").
 */
@Tag("correlation")
class CorrelationIT {

    static final Path IDS = Path.of("/workspace/integration-tests/target/correlation-ids.properties");
    final Gateway gw = new Gateway();

    @Test
    void aSuppliedIdentifierIsEchoedAndAnInvalidOneIsReplaced() throws Exception {
        String token = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read");
        String valid = "corr-" + UUID.randomUUID().toString().substring(0, 18);
        var ok = gw.get("/api/demo/context", token, "X-Request-ID", valid);
        assertThat(ok.status()).isEqualTo(200);
        assertThat(ok.headers().allValues("X-Request-ID")).as("one header, our value").containsExactly(valid);
        assertThat(ok.json().get("requestId")).as("the service saw the same identifier").isEqualTo(valid);

        String invalid = "evil id;" + UUID.randomUUID().toString().substring(0, 8) + "<x>";
        var replaced = gw.get("/api/demo/context", token, "X-Request-ID", invalid);
        assertThat(replaced.status()).isEqualTo(200);
        String generated = replaced.headers().firstValue("X-Request-ID").orElseThrow();
        assertThat(generated).isNotEqualTo(invalid).matches("[A-Za-z0-9-]{8,64}");
        assertThat(replaced.json().get("requestId")).isEqualTo(generated);

        var anonymous = gw.get("/api/projects", null, "X-Request-ID", "anon-" + valid.substring(5));
        assertThat(anonymous.status()).isEqualTo(401);
        assertThat(anonymous.headers().firstValue("X-Request-ID")).hasValue("anon-" + valid.substring(5));

        Properties p = new Properties();
        p.setProperty("valid", valid); p.setProperty("generated", generated); p.setProperty("invalid", invalid);
        Files.createDirectories(IDS.getParent());
        try (OutputStream out = Files.newOutputStream(IDS)) { p.store(out, "correlation identifiers used by the test"); }
    }
}
