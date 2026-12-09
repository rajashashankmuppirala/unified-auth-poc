package com.shashank.unifiedauth.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jwt.JWTClaimsSet;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

/** T061: the connection certificate must be the workload the token names; there is no way to switch this off. */
class CallerAuthorizationManagerTest {

    final TestKeys keys;
    CallerAuthorizationManagerTest() throws Exception { keys = new TestKeys(); }

    PlatformAuthenticationToken token(JWTClaimsSet claims) throws Exception {
        Jwt jwt = keys.decoder().decode(keys.sign(claims));
        return (PlatformAuthenticationToken) new PlatformJwtAuthenticationConverter(java.util.Set.of("project:read")).convert(jwt);
    }

    boolean allowed(PlatformAuthenticationToken token) {
        return new CallerAuthorizationManager()
                .authorize(() -> token, new RequestAuthorizationContext(new MockHttpServletRequest())).isGranted();
    }

    @Test
    void anInternalBearerTokenWorksWithoutATlsPeer() throws Exception {
        assertThat(allowed(token(keys.good().build()))).isTrue();
        assertThat(allowed(token(keys.good().claim("act", null).build()))).isTrue();
    }

    @Test
    void mismatchedActorsAndProofOfPossessionTokensAreRefused() throws Exception {
        assertThat(allowed(token(keys.good().claim("act", Map.of("sub", "service-a")).build()))).isFalse();
        assertThat(allowed(token(keys.good().claim("cnf", Map.of("x5t#S256", "thumbprint")).build()))).isFalse();
    }

    @Test
    void ownScopesAreTheOnlySourceOfAuthority() throws Exception {
        var t = token(keys.good().claim("scope", List.of("project:read", "report:read", "report:generate")).claim("roles", List.of("USER", "ADMIN")).build());
        assertThat(t.getAuthorities()).extracting(Object::toString).containsExactlyInAnyOrder("SCOPE_project:read", "ROLE_USER", "ROLE_ADMIN");
        assertThat(t.platformPrincipal().scopes()).as("the principal still records what travelled in the token").contains("report:read");
    }

    @Test
    void thePrincipalDistinguishesHumansFromMachinesAndKeepsNoCredential() throws Exception {
        var user = token(keys.good().build()).platformPrincipal();
        assertThat(user.isUser()).isTrue(); assertThat(user.actor()).isEqualTo("api-gateway"); assertThat(user.clientId()).isEqualTo("api-gateway");
        var machine = token(keys.good().subject("external-automation-client").claim("principal_type", "machine").claim("roles", null).claim("act", null).build()).platformPrincipal();
        assertThat(machine.isMachine()).isTrue(); assertThat(machine.roles()).isEmpty(); assertThat(machine.actor()).isNull();
        assertThat(user.toString()).doesNotContain("eyJ").doesNotContain("scope");
    }
}
