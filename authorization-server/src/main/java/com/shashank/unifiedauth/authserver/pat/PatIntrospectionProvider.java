package com.shashank.unifiedauth.authserver.pat;

import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenIntrospection;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationToken;

/**
 * Introspection of PATs (T105, FR-016, FR-055). A {@code pat_}-prefixed value is answered here and never reaches the built-in provider; everything else is
 * delegated. Unknown, expired, revoked and disabled-owner PATs are all just {@code active=false}. The response never contains the secret or the hash.
 */
public class PatIntrospectionProvider implements AuthenticationProvider {

    private final PatService pats;
    private final AuthenticationProvider delegate;

    public PatIntrospectionProvider(PatService pats, AuthenticationProvider delegate) { this.pats = pats; this.delegate = delegate; }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        OAuth2TokenIntrospectionAuthenticationToken request = (OAuth2TokenIntrospectionAuthenticationToken) authentication;
        if (request.getToken() == null || !request.getToken().startsWith("pat_")) return delegate.authenticate(authentication);
        var valid = pats.validate(request.getToken());
        com.shashank.unifiedauth.authserver.audit.AuthServerEvents.patValidation(valid.isPresent() ? "active" : "inactive");
        OAuth2TokenIntrospection claims;
        if (valid.isEmpty()) {
            claims = OAuth2TokenIntrospection.builder().build();                        // active=false
        } else {
            var v = valid.get();
            claims = OAuth2TokenIntrospection.builder(true).subject(v.owner().id()).clientId("pat").expiresAt(v.pat().expiresAt()).issuedAt(v.pat().createdAt())
                    .scopes(s -> s.addAll(v.effectiveScopes())).claim("principal_type", "user").claim("auth_method", "pat").claim("pat_id", v.pat().id())
                    .claim("roles", new java.util.ArrayList<>(v.roles())).build();
        }
        return new OAuth2TokenIntrospectionAuthenticationToken(request.getToken(), (Authentication) request.getPrincipal(), claims);
    }

    @Override
    public boolean supports(Class<?> authentication) { return delegate.supports(authentication); }
}
