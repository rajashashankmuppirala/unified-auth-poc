package com.shashank.unifiedauth.reports;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.security.PlatformPrincipal;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** T141: the internal rebuild is for exactly one identity: the machine service-a acting as itself. */
class MachineOnlyPolicyTest {

    final ReportAccessPolicy policy = new ReportAccessPolicy();

    static PlatformPrincipal p(String id, PlatformPrincipal.Type type, String actor, List<String> roles) {
        return new PlatformPrincipal(id, type, "service-a", actor, Set.of("report:system"), roles, "service-b", "client_credentials", "client_credentials", "cc_1", false);
    }

    @Test
    void onlyTheMachineServiceAWithoutAnActorMayRebuild() {
        assertThat(policy.mayRebuild(p("service-a", PlatformPrincipal.Type.MACHINE, null, List.of()))).isTrue();
        assertThat(policy.mayRebuild(p("service-b", PlatformPrincipal.Type.MACHINE, null, List.of()))).as("another machine").isFalse();
        assertThat(policy.mayRebuild(p("usr_1", PlatformPrincipal.Type.USER, "service-a", List.of("ADMIN")))).as("an administrator acting through service-a").isFalse();
        assertThat(policy.mayRebuild(p("service-a", PlatformPrincipal.Type.USER, null, List.of("ADMIN")))).as("a user with the machine's name").isFalse();
        assertThat(policy.mayRebuild(p("service-a", PlatformPrincipal.Type.MACHINE, "api-gateway", List.of()))).as("a machine token that names an actor").isFalse();
    }
}
