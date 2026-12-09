package com.shashank.unifiedauth.authserver.exchange;

import java.util.ArrayList;
import java.util.TreeSet;
import java.util.Optional;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenIntrospection;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationToken;

/**
 * Makes the Gateway's introspection of an external ACCESS token answer with what the subject holds NOW (T167, FR-047). The framework only reports the scopes the token was issued with and
 * whether it is revoked or expired; this adds the checks the exchange itself would make (the account is still enabled, the client still exists) and replaces the scopes with today's
 * effective set (token scopes limited by the role's current permissions) plus the current roles. It is what lets the Gateway's cache key include the CURRENT permissions and so never
 * serve a token that was exchanged under permissions the user has since lost. Refresh tokens and every other kind of token are passed through untouched.
 */
public class ExternalIntrospectionAugmenter implements AuthenticationProvider {

    private final AuthenticationProvider delegate;
    private final OAuthSubjectResolver resolver;

    public ExternalIntrospectionAugmenter(AuthenticationProvider delegate, OAuthSubjectResolver resolver) {
        this.delegate = delegate;
        this.resolver = resolver;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        Authentication answered = delegate.authenticate(authentication);
        if (!(answered instanceof OAuth2TokenIntrospectionAuthenticationToken result) || !result.getTokenClaims().isActive()) return answered;
        if (!"Bearer".equals(result.getTokenClaims().getTokenType())) return answered;                           // only access tokens carry a token type
        Optional<ResolvedSubject> subject = resolver.resolve(result.getToken());
        if (subject.isEmpty()) return new OAuth2TokenIntrospectionAuthenticationToken(result.getToken(), (Authentication) result.getPrincipal(), OAuth2TokenIntrospection.builder().build());   // inactive
        ResolvedSubject s = subject.get();
        OAuth2TokenIntrospection.Builder b = OAuth2TokenIntrospection.withClaims(result.getTokenClaims().getClaims()).scopes(list -> { list.clear(); list.addAll(new TreeSet<>(s.scopes())); });
        if (!s.machine()) b.claim("roles", new ArrayList<>(s.roles()));
        return new OAuth2TokenIntrospectionAuthenticationToken(result.getToken(), (Authentication) result.getPrincipal(), b.build());
    }

    @Override
    public boolean supports(Class<?> authentication) { return delegate.supports(authentication); }
}
