package com.shashank.unifiedauth.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jwt.JWTClaimsSet;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.Base64;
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

    boolean allowed(CallerAuthorizationManager m, PlatformAuthenticationToken t, X509Certificate... chain) {
        MockHttpServletRequest req = new MockHttpServletRequest();
        if (chain.length > 0) req.setAttribute("jakarta.servlet.request.X509Certificate", chain);
        return m.authorize(() -> t, new RequestAuthorizationContext(req)).isGranted();
    }

    @Test
    void theNamedWorkloadIsAcceptedAndEveryOtherPresenterIsNot() throws Exception {
        var m = new CallerAuthorizationManager(keys.props);
        var t = token(keys.good().build());
        assertThat(allowed(m, t, TestCerts.workload("api-gateway"))).isTrue();
        assertThat(allowed(m, t, TestCerts.workload("service-a"))).as("another registered workload holding a valid token").isFalse();
        assertThat(allowed(m, t, TestCerts.workload("intruder"))).isFalse();
        assertThat(allowed(m, t)).as("no certificate on the connection").isFalse();
    }

    @Test
    void theActorMustBeTheSameWorkloadAsTheClient() throws Exception {
        var m = new CallerAuthorizationManager(keys.props);
        assertThat(allowed(m, token(keys.good().claim("act", Map.of("sub", "service-a")).build()), TestCerts.workload("api-gateway"))).isFalse();
        assertThat(allowed(m, token(keys.good().claim("act", null).build()), TestCerts.workload("api-gateway"))).as("no act is fine for an independent machine call").isTrue();
    }

    @Test
    void aSubjectDnDifferingInAnyRdnIsRefused() throws Exception {
        var m = new CallerAuthorizationManager(keys.props);
        var t = token(keys.good().build());
        assertThat(allowed(m, t, TestCerts.make("O=uagp,OU=other,CN=api-gateway", null).cert())).isFalse();
        assertThat(allowed(m, t, TestCerts.make("O=evil,OU=workload,CN=api-gateway", null).cert())).isFalse();
    }

    @Test
    void bindingModeRequiresTheCnfThumbprintOfThePresentedCertificate() throws Exception {
        var strict = new PlatformSecurityProperties(keys.props.role(), keys.props.sslBundle(), keys.props.issuerUri(), keys.props.jwkSetUri(), keys.props.audience(), keys.props.allowedCallers(), true, keys.props.clockSkew(), keys.props.ownScopes(), keys.props.workloads());
        var m = new CallerAuthorizationManager(strict);
        X509Certificate cert = TestCerts.workload("api-gateway");
        String thumb = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
        assertThat(allowed(m, token(keys.good().claim("cnf", Map.of("x5t#S256", thumb)).build()), cert)).isTrue();
        assertThat(allowed(m, token(keys.good().claim("cnf", Map.of("x5t#S256", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")).build()), cert)).as("wrong thumbprint").isFalse();
        assertThat(allowed(m, token(keys.good().build()), cert)).as("a token without cnf is not enough in binding mode").isFalse();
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
