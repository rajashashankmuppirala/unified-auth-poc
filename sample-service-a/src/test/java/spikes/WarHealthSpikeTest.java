package spikes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/**
 * SPIKE 4b (throwaway, T026): runs scripts/spikes/war-health.sh, which deploys service-a.war into the external Tomcat
 * image and records whether Actuator health and a separate management port work there. Runs only with
 * UAGP_RUN_SPIKE4B=true because it needs Docker, the built images, and the built WAR.
 */
class WarHealthSpikeTest {
    @Test
    void healthWorksThroughTheBusinessConnectorAndAManagementPortIsNotHonoured() throws Exception {
        assumeTrue("true".equals(System.getenv("UAGP_RUN_SPIKE4B")), "set UAGP_RUN_SPIKE4B=true to run (needs Docker)");
        Process p = new ProcessBuilder("bash", "scripts/spikes/war-health.sh").directory(Path.of("..").toFile()).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes());
        assertThat(p.waitFor(240, TimeUnit.SECONDS)).isTrue();
        assertThat(out).contains("\"status\":\"UP\"");                                  // control variant: health UP
        String withPort = out.substring(out.indexOf("management.server.port=9001 set"), out.indexOf("no separate management port"));
        assertThat(withPort).contains("STARTED").doesNotContain("9001:").doesNotContain("\"status\":\"UP\"");
    }
}
