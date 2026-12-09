package com.shashank.unifiedauth.authserver.tokens;

import com.shashank.unifiedauth.authserver.identity.UserRepository;
import java.util.Set;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

/**
 * Wraps the framework's authorization-request provider and narrows the requested scopes to the signed-in user's
 * permissions before the authorization is created, so the stored authorization, the access-token scope claim, and
 * the token response all carry the same set (T037, FR-061).
 */
public class ScopeNarrowingAuthenticationProvider implements AuthenticationProvider {

    private final AuthenticationProvider delegate;
    private final UserRepository users;
    private final RegisteredClientRepository clients;

    public ScopeNarrowingAuthenticationProvider(AuthenticationProvider delegate, UserRepository users, RegisteredClientRepository clients) {
        this.delegate = delegate;
        this.users = users;
        this.clients = clients;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        if (authentication instanceof OAuth2AuthorizationCodeRequestAuthenticationToken request && request.getAuthorizationCode() == null
                && request.getPrincipal() instanceof Authentication user && user.isAuthenticated() && !request.getScopes().isEmpty()) {
            RegisteredClient client = clients.findByClientId(request.getClientId());
            if (client != null && IssuanceScopePolicy.withinRegistration(request.getScopes(), client.getScopes())) {
                Set<String> narrowed = IssuanceScopePolicy.narrow(request.getScopes(), client.getScopes(), users.rolesOf(user.getName()));
                authentication = new OAuth2AuthorizationCodeRequestAuthenticationToken(request.getAuthorizationUri(), request.getClientId(),
                        user, request.getRedirectUri(), request.getState(), narrowed, request.getAdditionalParameters());
            }
        }
        return delegate.authenticate(authentication);
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return delegate.supports(authentication);
    }
}
