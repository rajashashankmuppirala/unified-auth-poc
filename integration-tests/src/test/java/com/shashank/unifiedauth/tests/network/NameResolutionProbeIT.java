package com.shashank.unifiedauth.tests.network;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * T022: each runner resolves exactly the names its role permits. The Docker networks, not the test, enforce
 * this: a name resolves only on networks where the target container has an alias.
 */
@Tag("probe")
class NameResolutionProbeIT {

    static final Set<String> ALL = Set.of("auth.uagp.localhost", "idp.uagp.localhost", "app-a.uagp.localhost", "app-b.uagp.localhost",
            "bff.uagp.localhost", "auth.uagp.internal", "idp.uagp.internal", "tomcat.uagp.internal");

    /** names a role must resolve; every other name in ALL must NOT resolve */
    static final Map<String, Set<String>> MUST_RESOLVE = Map.of(
            "public", Set.of("auth.uagp.localhost", "idp.uagp.localhost", "app-a.uagp.localhost", "app-b.uagp.localhost", "bff.uagp.localhost"),
            "private", ALL,
            "cross", ALL);

    @Test
    void runnerResolvesExactlyTheNamesItsRolePermits() {
        String role = System.getenv("RUNNER_ROLE");
        assertThat(role).as("RUNNER_ROLE").isIn(MUST_RESOLVE.keySet());
        Set<String> expected = MUST_RESOLVE.get(role);
        for (String name : ALL) {
            boolean resolves = resolves(name);
            assertThat(resolves).as("role=%s name=%s resolves", role, name).isEqualTo(expected.contains(name));
        }
    }

    @Test
    void publicRunnerCannotSeeTheBusinessContainerOrThePrivateListener() {
        if (!"public".equals(System.getenv("RUNNER_ROLE"))) return;
        assertThat(resolves("tomcat.uagp.internal")).isFalse();
        assertThat(resolves("auth.uagp.internal")).isFalse();
        assertThat(resolves("idp.uagp.internal")).isFalse();
    }

    @Test
    void crossRunnerResolvesKeycloakGatewayAndPrivateAuthorizationServer() {
        if (!"cross".equals(System.getenv("RUNNER_ROLE"))) return;
        assertThat(resolves("idp.uagp.localhost")).isTrue();
        assertThat(resolves("app-a.uagp.localhost")).isTrue();
        assertThat(resolves("auth.uagp.internal")).isTrue();
    }

    private static boolean resolves(String host) {
        try {
            InetAddress.getByName(host);
            return true;
        } catch (UnknownHostException e) {
            return false;
        }
    }
}
