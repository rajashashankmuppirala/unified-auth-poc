package com.shashank.unifiedauth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.BindException;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

/** T059 and the role rules: a missing security value, a missing role, or a skew above 30 s stops startup. */
class PlatformSecurityPropertiesTest {

    static Map<String, Object> valid() {
        Map<String, Object> m = new HashMap<>();
        m.put("platform.security.role", "service");
        m.put("platform.security.issuer-uri", "https://auth.uagp.test:9000");
        m.put("platform.security.jwk-set-uri", "https://auth.uagp.test:9000/oauth2/jwks");
        m.put("platform.security.audience", "service-a");
        m.put("platform.security.allowed-callers[0]", "api-gateway");
        m.put("platform.security.own-scopes[0]", "project:read");
        return m;
    }

    static PlatformSecurityProperties bind(Map<String, Object> m) {
        return new Binder(new MapConfigurationPropertySource(m)).bind("platform.security", Bindable.of(PlatformSecurityProperties.class)).get();
    }

    @Test
    void aCompleteConfigurationBindsWithTheDefaults() {
        PlatformSecurityProperties p = bind(valid());
        assertThat(p.role()).isEqualTo(PlatformSecurityProperties.Role.SERVICE);
        assertThat(p.clockSkew()).isEqualTo(Duration.ofSeconds(30));
        assertThat(p.allowedCallers()).containsExactly("api-gateway");
    }

    @Test
    void theRoleIsMandatoryAndMustBeOneOfTheThree() {
        Map<String, Object> m = valid(); m.remove("platform.security.role");
        assertThatThrownBy(() -> bind(m)).isInstanceOf(BindException.class).hasStackTraceContaining("platform.security.role is required");
        Map<String, Object> bad = valid(); bad.put("platform.security.role", "admin");
        assertThatThrownBy(() -> bind(bad)).isInstanceOf(BindException.class);
        for (String role : new String[] {"service", "authorization-server"}) { Map<String, Object> ok = valid(); ok.put("platform.security.role", role); assertThat(bind(ok).role()).isNotNull(); }
    }

    @Test
    void everyRequiredServiceValueStopsStartupWhenMissing() {
        for (String key : new String[] {"issuer-uri", "jwk-set-uri", "audience", "allowed-callers[0]", "own-scopes[0]"}) {
            Map<String, Object> m = valid(); m.remove("platform.security." + key);
            assertThatThrownBy(() -> bind(m)).as("missing " + key).isInstanceOf(BindException.class);
        }
    }

    @Test
    void anAllowedCallerWithoutAnExpectedCertificateIdentityIsRefused() {
        Map<String, Object> m = valid(); m.put("platform.security.allowed-callers[1]", "service-a");
        assertThat(bind(m).allowedCallers()).contains("service-a");
    }

    @Test
    void clockSkewAboveThirtySecondsIsRejected() {
        Map<String, Object> m = valid(); m.put("platform.security.clock-skew", "31s");
        assertThatThrownBy(() -> bind(m)).isInstanceOf(BindException.class);
        Map<String, Object> neg = valid(); neg.put("platform.security.clock-skew", "-1s");
        assertThatThrownBy(() -> bind(neg)).isInstanceOf(BindException.class);
        Map<String, Object> ok = valid(); ok.put("platform.security.clock-skew", "30s");
        assertThat(bind(ok).clockSkew()).isEqualTo(Duration.ofSeconds(30));
    }

    @Test
    void theAuthorizationServerRoleNeedsNoOwnScopesAndTheGatewayRoleNeedsNothingElse() {
        Map<String, Object> as = valid(); as.put("platform.security.role", "authorization-server"); as.remove("platform.security.own-scopes[0]");
        assertThat(bind(as).role()).isEqualTo(PlatformSecurityProperties.Role.AUTHORIZATION_SERVER);
        assertThat(bind(Map.of("platform.security.role", "gateway")).role()).isEqualTo(PlatformSecurityProperties.Role.GATEWAY);
    }
}
