package com.shashank.unifiedauth.authserver.exchange;

import com.shashank.unifiedauth.authserver.config.ListenerGuard;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationToken;

/**
 * Internal client credentials (T057, FR-039, FR-064, G-09). Workload clients (mutual TLS) get a token only for a registered
 * (client, audience, scope) entry and only on the private listener; {@code service-b} and unknown workloads are refused. External
 * (secret-authenticated) clients keep the ordinary behaviour and can never obtain an internal profile.
 */
public class InternalClientCredentialsValidator implements AuthenticationProvider {

    private final AuthenticationProvider delegate;
    private final ExchangeProperties props;
    private final ListenerGuard listeners;

    public InternalClientCredentialsValidator(AuthenticationProvider delegate, ExchangeProperties props, ListenerGuard listeners) {
        this.delegate = delegate;
        this.props = props;
        this.listeners = listeners;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        OAuth2ClientCredentialsAuthenticationToken request = (OAuth2ClientCredentialsAuthenticationToken) authentication;
        if (request.getPrincipal() instanceof OAuth2ClientAuthenticationToken client && client.getRegisteredClient() != null
                && client.getRegisteredClient().getClientAuthenticationMethods().contains(ClientAuthenticationMethod.TLS_CLIENT_AUTH)) {
            if (!listeners.onPrivateListener()) throw ExchangeErrors.unauthorizedClient("Workload credentials are not available on this listener");
            Optional<ExchangeProperties.MachineCall> entry = props.machineCalls().stream().filter(m -> m.client().equals(client.getRegisteredClient().getClientId())).findFirst();
            if (entry.isEmpty()) throw ExchangeErrors.unauthorizedClient("Client has no internal client-credentials entry");
            Set<String> requested = request.getScopes().isEmpty() ? new LinkedHashSet<>(entry.get().scopes()) : new LinkedHashSet<>(request.getScopes());
            if (!entry.get().scopes().containsAll(requested)) throw ExchangeErrors.invalidScope("Scope is not permitted for this client");
            authentication = new OAuth2ClientCredentialsAuthenticationToken(client, requested, request.getAdditionalParameters());
        }
        return delegate.authenticate(authentication);
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return delegate.supports(authentication);
    }
}
