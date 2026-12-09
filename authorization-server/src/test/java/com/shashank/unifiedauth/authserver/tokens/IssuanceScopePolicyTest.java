package com.shashank.unifiedauth.authserver.tokens;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

/** T037: issued = requested ∩ client registration ∩ user permissions. */
class IssuanceScopePolicyTest {

    static final List<String> APP_A = List.of("openid", "profile", "project:read", "project:write", "project:admin", "report:read", "report:generate", "pat:manage", "identity:admin");
    static final List<String> APP_B = List.of("openid", "profile", "report:read", "report:generate", "report:admin");

    @Test
    void aViewerAskingForWriteScopesGetsNoWriteScopes() {
        assertThat(IssuanceScopePolicy.narrow(List.of("openid", "project:read", "project:write", "report:generate"), APP_A, List.of("VIEWER")))
                .containsExactly("openid", "project:read");
    }

    @Test
    void anOrdinaryUserDoesNotGetAdministratorScopesEvenIfTheClientMayRequestThem() {
        assertThat(IssuanceScopePolicy.narrow(APP_A, APP_A, List.of("USER"))).containsExactlyInAnyOrder("openid", "profile", "project:read", "project:write", "report:read", "report:generate", "pat:manage");
    }

    @Test
    void anAdministratorGetsTheIntersectionWithTheClientRegistration() {
        assertThat(IssuanceScopePolicy.narrow(APP_A, APP_A, List.of("ADMIN"))).containsExactlyInAnyOrderElementsOf(APP_A);
        assertThat(IssuanceScopePolicy.narrow(List.of("report:admin", "report:read"), APP_A, List.of("ADMIN"))).as("app A cannot carry report:admin").containsExactly("report:read");
        assertThat(IssuanceScopePolicy.narrow(List.of("report:admin", "report:read"), APP_B, List.of("ADMIN"))).containsExactly("report:admin", "report:read");
    }

    @Test
    void signInScopesAreNotPermissionBound() {
        assertThat(IssuanceScopePolicy.narrow(List.of("openid", "profile"), APP_B, List.of())).containsExactly("openid", "profile");
    }

    @Test
    void aUserWithNoRolesGetsOnlySignInScopes() {
        assertThat(IssuanceScopePolicy.narrow(APP_A, APP_A, List.of())).containsExactlyInAnyOrder("openid", "profile");
    }

    @Test
    void machineOnlyScopesAreNeverNarrowedIntoAHumanToken() {
        assertThat(IssuanceScopePolicy.narrow(List.of("report:system", "report:read"), List.of("report:system", "report:read"), List.of("ADMIN"))).containsExactly("report:read");
    }

    @Test
    void scopesOutsideTheRegistrationAreDetectedSoTheFrameworkCanRefuseThemExplicitly() {
        assertThat(IssuanceScopePolicy.withinRegistration(List.of("project:read"), APP_B)).isFalse();
        assertThat(IssuanceScopePolicy.withinRegistration(List.of("report:read", "openid"), APP_B)).isTrue();
    }
}
