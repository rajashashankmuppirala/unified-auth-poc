package com.shashank.unifiedauth.authserver.exchange;

import static com.shashank.unifiedauth.authserver.exchange.ExchangeTestSupport.machine;
import static com.shashank.unifiedauth.authserver.exchange.ExchangeTestSupport.pat;
import static com.shashank.unifiedauth.authserver.exchange.ExchangeTestSupport.user;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;

/** T053: the evaluator reproduces every row of matrices.md §Token exchange policy; anything else is refused. */
class ExchangePolicyTest {

    static final Instant EXP = Instant.parse("2030-01-01T00:00:00Z");
    static final Set<String> USER_SCOPES = Set.of("project:read", "project:write", "report:read", "report:generate", "pat:manage");

    ExchangePolicy policy() throws Exception { return new ExchangePolicy(ExchangeTestSupport.props()); }

    @Test
    void theGatewayMayExchangeAUserTokenForServiceAWithProjectAndDelegableReportScopes() throws Exception {
        var d = policy().evaluate("api-gateway", user("usr_1", "interactive", USER_SCOPES, List.of("USER"), EXP), "service-a", Set.of("project:read", "report:read"));
        assertThat(d.audience()).isEqualTo("service-a");
        assertThat(d.scopes()).containsExactlyInAnyOrder("project:read", "report:read");
    }

    @Test
    void serviceBTakesReportScopesOnly() throws Exception {
        var s = user("usr_1", "interactive", USER_SCOPES, List.of("USER"), EXP);
        assertThat(policy().evaluate("api-gateway", s, "service-b", Set.of("report:generate")).scopes()).containsExactly("report:generate");
        assertThatThrownBy(() -> policy().evaluate("api-gateway", s, "service-b", Set.of("project:read"))).extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode()).isEqualTo("invalid_scope");
    }

    @Test
    void aScopeTheSubjectDoesNotHoldIsRefusedInFullAndNeverDropped() throws Exception {
        var viewer = user("usr_3", "interactive", Set.of("project:read", "report:read", "pat:manage"), List.of("VIEWER"), EXP);
        assertThatThrownBy(() -> policy().evaluate("api-gateway", viewer, "service-a", Set.of("project:read", "project:write")))
                .isInstanceOf(OAuth2AuthenticationException.class).extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode()).isEqualTo("invalid_scope");
    }

    @Test
    void emptyOrOutOfRowScopesAreRefused() throws Exception {
        var s = user("usr_1", "interactive", USER_SCOPES, List.of("USER"), EXP);
        assertThatThrownBy(() -> policy().evaluate("api-gateway", s, "service-a", Set.of())).extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode()).isEqualTo("invalid_scope");
        assertThatThrownBy(() -> policy().evaluate("api-gateway", s, "service-a", Set.of("report:system"))).extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode()).isEqualTo("invalid_scope");
    }

    @Test
    void identityApiNeedsAnInteractiveUserAndCarriesThroughOnlyTheHeldPatGrantableScopes() throws Exception {
        var interactive = user("usr_1", "interactive", USER_SCOPES, List.of("USER"), EXP);
        var d = policy().evaluate("api-gateway", interactive, "identity-api", Set.of("pat:manage"));
        assertThat(d.scopes()).containsExactlyInAnyOrder("pat:manage", "project:read", "project:write", "report:read", "report:generate");   // never pat:manage twice, never what is not held
        var narrow = user("usr_1", "interactive", Set.of("pat:manage", "project:read"), List.of("USER"), EXP);
        assertThat(policy().evaluate("api-gateway", narrow, "identity-api", Set.of("pat:manage")).scopes()).containsExactlyInAnyOrder("pat:manage", "project:read");
        var notInteractive = user("usr_1", "pat", USER_SCOPES, List.of("USER"), EXP);
        assertThatThrownBy(() -> policy().evaluate("api-gateway", notInteractive, "identity-api", Set.of("pat:manage"))).extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode()).isEqualTo("invalid_target");
    }

    @Test
    void carryThroughHappensOnlyOnThePatManageRoute() throws Exception {
        var admin = user("usr_4", "interactive", Set.of("identity:admin", "project:read", "pat:manage"), List.of("ADMIN"), EXP);
        assertThat(policy().evaluate("api-gateway", admin, "identity-api", Set.of("identity:admin")).scopes()).containsExactly("identity:admin");
        assertThat(policy().evaluate("api-gateway", admin, "service-a", Set.of("project:read")).scopes()).containsExactly("project:read");
    }

    @Test
    void machinesReachServiceBWithTheirOwnScopeButNeverServiceAOrTheIdentityApi() throws Exception {
        var m = machine(Set.of("report:read"), EXP);
        assertThat(policy().evaluate("api-gateway", m, "service-b", Set.of("report:read")).scopes()).containsExactly("report:read");
        assertThatThrownBy(() -> policy().evaluate("api-gateway", m, "service-a", Set.of("project:read"))).extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode()).isEqualTo("invalid_scope");
        assertThatThrownBy(() -> policy().evaluate("api-gateway", m, "identity-api", Set.of("pat:manage"))).extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode()).isEqualTo("invalid_target");
    }

    @Test
    void aPatMayReachBusinessServicesButNeverTheIdentityApi() throws Exception {
        var p = pat("usr_1", Set.of("project:read", "report:read"), EXP);
        assertThat(policy().evaluate("api-gateway", p, "service-a", Set.of("project:read")).scopes()).containsExactly("project:read");
        assertThatThrownBy(() -> policy().evaluate("api-gateway", p, "identity-api", Set.of("pat:manage"))).extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode()).isEqualTo("invalid_target");
    }

    @Test
    void unknownClientsAndUnknownAudiencesAreRefused() throws Exception {
        var s = user("usr_1", "interactive", USER_SCOPES, List.of("USER"), EXP);
        for (String client : new String[] {"external-automation-client", "service-b", "spa-app-a", "intruder"}) {
            assertThatThrownBy(() -> policy().evaluate(client, s, "service-a", Set.of("project:read"))).extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode()).as(client).isEqualTo("unauthorized_client");
        }
        assertThatThrownBy(() -> policy().evaluate("api-gateway", s, "service-c", Set.of("project:read"))).extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode()).isEqualTo("invalid_target");
        assertThatThrownBy(() -> policy().evaluate("api-gateway", s, "gateway-api", Set.of("project:read"))).extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode()).isEqualTo("invalid_target");
    }

    @Test
    void theConfiguredPolicyHasExactlyTheMatrixRows() throws Exception {
        var rows = ExchangeTestSupport.props().policies();
        assertThat(rows).extracting(r -> r.client() + "/" + r.subjectKind() + "/" + r.audience()).containsExactlyInAnyOrder(
                "api-gateway/oauth/service-a", "api-gateway/oauth/service-b", "api-gateway/oauth/identity-api", "api-gateway/pat/service-a", "api-gateway/pat/service-b", "service-a/internal/service-b");
        assertThat(ExchangeTestSupport.props().machineCalls()).singleElement().satisfies(m -> { assertThat(m.client()).isEqualTo("service-a"); assertThat(m.audience()).isEqualTo("service-b"); assertThat(m.scopes()).containsExactly("report:system"); });
        assertThat(ExchangeTestSupport.props().internalTtlSeconds()).isEqualTo(120);
    }

    // ---- delegation (T136, FR-037, FR-056, AC-036, AC-037, AC-063) ----

    static ResolvedSubject delegated(String audience, String priorActor, Set<String> scopes) {
        return new ResolvedSubject(ResolvedSubject.Kind.INTERNAL, "usr_1", false, "spa-app-a", "auth-1", "interactive", scopes, List.of("USER"), EXP, audience, priorActor, "oauth");
    }

    private static String code(Throwable e) { return ((OAuth2AuthenticationException) e).getError().getErrorCode(); }

    @Test
    void serviceAMayDelegateReportScopesToServiceBForAGatewayObtainedTokenAddressedToIt() throws Exception {
        var d = policy().evaluate("service-a", delegated("service-a", "api-gateway", USER_SCOPES), "service-b", Set.of("report:read", "report:generate"));
        assertThat(d.audience()).isEqualTo("service-b");
        assertThat(d.scopes()).containsExactlyInAnyOrder("report:read", "report:generate");
        assertThat(policy().mayDelegate("service-a")).isTrue();
        assertThat(policy().mayDelegate("api-gateway")).as("the Gateway never presents an internal token").isFalse();
    }

    @Test
    void everyOtherDelegationPathIsRefused() throws Exception {
        var ok = delegated("service-a", "api-gateway", USER_SCOPES);
        assertThatThrownBy(() -> policy().evaluate("service-b", delegated("service-b", "api-gateway", USER_SCOPES), "service-a", Set.of("report:read"))).as("B to A").extracting(e -> code(e)).isEqualTo("unauthorized_client");
        assertThatThrownBy(() -> policy().evaluate("service-a", ok, "service-a", Set.of("report:read"))).as("A to A").extracting(e -> code(e)).isEqualTo("invalid_target");
        assertThatThrownBy(() -> policy().evaluate("service-a", ok, "identity-api", Set.of("pat:manage"))).as("A to the identity API").extracting(e -> code(e)).isEqualTo("invalid_target");
        assertThatThrownBy(() -> policy().evaluate("service-a", delegated("service-b", "api-gateway", USER_SCOPES), "service-b", Set.of("report:read"))).as("token not addressed to the caller").extracting(e -> code(e)).isEqualTo("invalid_target");
        assertThatThrownBy(() -> policy().evaluate("service-a", delegated("service-a", "service-a", USER_SCOPES), "service-b", Set.of("report:read"))).as("token not obtained by the Gateway (already delegated)").extracting(e -> code(e)).isEqualTo("invalid_target");
        assertThatThrownBy(() -> policy().evaluate("service-a", delegated("service-a", null, USER_SCOPES), "service-b", Set.of("report:read"))).as("no actor").extracting(e -> code(e)).isEqualTo("invalid_target");
    }

    @Test
    void delegationCannotExpandWhatTheSourceHolds() throws Exception {
        var viewer = delegated("service-a", "api-gateway", Set.of("project:read", "report:read"));
        assertThatThrownBy(() -> policy().evaluate("service-a", viewer, "service-b", Set.of("report:read", "report:generate"))).as("scope the source lacks").extracting(e -> code(e)).isEqualTo("invalid_scope");
        assertThatThrownBy(() -> policy().evaluate("service-a", delegated("service-a", "api-gateway", USER_SCOPES), "service-b", Set.of("report:admin"))).as("scope outside the delegable set").extracting(e -> code(e)).isEqualTo("invalid_scope");
        assertThatThrownBy(() -> policy().evaluate("service-a", delegated("service-a", "api-gateway", USER_SCOPES), "service-b", Set.of("report:system"))).extracting(e -> code(e)).isEqualTo("invalid_scope");
        assertThatThrownBy(() -> policy().evaluate("service-a", delegated("service-a", "api-gateway", USER_SCOPES), "service-b", Set.of())).as("a scope is required").extracting(e -> code(e)).isEqualTo("invalid_scope");
    }
}
