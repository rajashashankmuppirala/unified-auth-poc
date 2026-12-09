package com.shashank.unifiedauth.authserver.exchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.authserver.config.ListenerGuard;
import com.shashank.unifiedauth.authserver.config.ListenerProperties;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/** T057: allowed (client, audience, scope, listener) entries only; service-b, unknown workloads and external clients are handled as specified. */
class InternalClientCredentialsValidatorTest {

    final ListenerGuard guard = new ListenerGuard(new ListenerProperties(9443, false, null));
    final ExchangeProperties props = new ExchangeProperties(List.of(), List.of(new ExchangeProperties.MachineCall("service-a", "service-b", List.of("report:system"))), 120);
    final AtomicReference<Authentication> delegated = new AtomicReference<>();
    final InternalClientCredentialsValidator validator = new InternalClientCredentialsValidator(new org.springframework.security.authentication.AuthenticationProvider() {
        public Authentication authenticate(Authentication a) { delegated.set(a); return a; }
        public boolean supports(Class<?> c) { return true; }
    }, props, guard);

    @AfterEach void clear() { RequestContextHolder.resetRequestAttributes(); }

    void on(int port) {
        MockHttpServletRequest r = new MockHttpServletRequest(); r.setLocalPort(port);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(r));
    }

    OAuth2ClientCredentialsAuthenticationToken request(String clientId, ClientAuthenticationMethod method, Set<String> scopes) {
        var registration = RegisteredClient.withId(clientId).clientId(clientId).clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC).authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).scope("report:system");
        if (method.equals(ClientAuthenticationMethod.TLS_CLIENT_AUTH)) registration.authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE);
        RegisteredClient c = registration.build();
        return new OAuth2ClientCredentialsAuthenticationToken(new OAuth2ClientAuthenticationToken(c, ClientAuthenticationMethod.CLIENT_SECRET_BASIC, null), scopes, Map.of());
    }

    private String code(Throwable t) { return ((OAuth2AuthenticationException) t).getError().getErrorCode(); }

    @Test
    void serviceAMayCallOnThePrivateListenerAndDefaultsToItsRegisteredScope() {
        on(9443);
        validator.authenticate(request("service-a", ClientAuthenticationMethod.TLS_CLIENT_AUTH, Set.of()));
        assertThat(((OAuth2ClientCredentialsAuthenticationToken) delegated.get()).getScopes()).containsExactly("report:system");
    }

    @Test
    void thePublicListenerRefusesWorkloadCredentialsAndNoRequestFailsClosed() {
        on(9000);
        assertThatThrownBy(() -> validator.authenticate(request("service-a", ClientAuthenticationMethod.TLS_CLIENT_AUTH, Set.of("report:system")))).satisfies(t -> assertThat(code(t)).isEqualTo("unauthorized_client"));
        RequestContextHolder.resetRequestAttributes();
        assertThatThrownBy(() -> validator.authenticate(request("service-a", ClientAuthenticationMethod.TLS_CLIENT_AUTH, Set.of("report:system")))).satisfies(t -> assertThat(code(t)).isEqualTo("unauthorized_client"));
    }

    @Test
    void serviceBAndUnknownWorkloadsHaveNoEntry() {
        on(9443);
        for (String id : new String[] {"service-b", "intruder", "api-gateway"}) {
            assertThatThrownBy(() -> validator.authenticate(request(id, ClientAuthenticationMethod.TLS_CLIENT_AUTH, Set.of("report:system")))).as(id).satisfies(t -> assertThat(code(t)).isEqualTo("unauthorized_client"));
        }
        assertThat(delegated.get()).isNull();
    }

    @Test
    void aScopeOutsideTheEntryIsRefused() {
        on(9443);
        assertThatThrownBy(() -> validator.authenticate(request("service-a", ClientAuthenticationMethod.TLS_CLIENT_AUTH, Set.of("report:read")))).satisfies(t -> assertThat(code(t)).isEqualTo("invalid_scope"));
        assertThatThrownBy(() -> validator.authenticate(request("service-a", ClientAuthenticationMethod.TLS_CLIENT_AUTH, Set.of("report:system", "project:admin")))).satisfies(t -> assertThat(code(t)).isEqualTo("invalid_scope"));
    }

    @Test
    void externalSecretClientsAreNotAffected() {
        on(9000);
        validator.authenticate(request("external-automation-client", ClientAuthenticationMethod.CLIENT_SECRET_BASIC, Set.of("report:read")));
        assertThat(((OAuth2ClientCredentialsAuthenticationToken) delegated.get()).getScopes()).containsExactly("report:read");
    }
}
