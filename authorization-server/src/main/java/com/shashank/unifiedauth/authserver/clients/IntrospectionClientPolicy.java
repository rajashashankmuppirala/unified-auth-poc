package com.shashank.unifiedauth.authserver.clients;

import java.util.Set;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationToken;

/**
 * Introspection (RFC 7662) is for the authorized Gateway client only (FR-055, AC-065, T042). A client that authenticates
 * successfully but is not on the allow-list is refused before the token is looked at, so it learns nothing about it.
 * The default allow-list is {@code api-gateway}, which authenticates with its client secret on the private listener.
 */
public class IntrospectionClientPolicy implements AuthenticationProvider {

    private final AuthenticationProvider delegate;
    private final Set<String> allowedClientIds;
    private final java.util.function.BooleanSupplier onPrivateListener;

    public IntrospectionClientPolicy(AuthenticationProvider delegate, Set<String> allowedClientIds, java.util.function.BooleanSupplier onPrivateListener) {
        this.delegate = delegate;
        this.onPrivateListener = onPrivateListener;
        this.allowedClientIds = Set.copyOf(allowedClientIds);
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        OAuth2TokenIntrospectionAuthenticationToken request = (OAuth2TokenIntrospectionAuthenticationToken) authentication;
        if (!onPrivateListener.getAsBoolean()) {
            throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT, "Introspection is not available on this listener", null));   // AC-065
        }
        if (!(request.getPrincipal() instanceof OAuth2ClientAuthenticationToken client) || !client.isAuthenticated() || client.getRegisteredClient() == null
                || !allowedClientIds.contains(client.getRegisteredClient().getClientId())) {
            throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT, "Client may not introspect tokens", null));
        }
        return delegate.authenticate(authentication);
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return delegate.supports(authentication);
    }
}
