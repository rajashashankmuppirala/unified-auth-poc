package com.shashank.unifiedauth.authserver.exchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenIntrospection;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationToken;

/** T167: introspection of an access token answers with what the subject holds NOW; anything else is left alone. */
class ExternalIntrospectionAugmenterTest {

    private OAuth2TokenIntrospectionAuthenticationToken answer(OAuth2TokenIntrospection claims) {
        return new OAuth2TokenIntrospectionAuthenticationToken("tok", mock(Authentication.class), claims);
    }

    private ExternalIntrospectionAugmenter augmenter(OAuth2TokenIntrospectionAuthenticationToken delegateAnswer, Optional<ResolvedSubject> resolved) {
        AuthenticationProvider delegate = mock(AuthenticationProvider.class);
        when(delegate.authenticate(org.mockito.ArgumentMatchers.any())).thenReturn(delegateAnswer);
        OAuthSubjectResolver resolver = mock(OAuthSubjectResolver.class);
        when(resolver.resolve("tok")).thenReturn(resolved);
        return new ExternalIntrospectionAugmenter(delegate, resolver);
    }

    private static OAuth2TokenIntrospection.Builder accessToken() {
        return OAuth2TokenIntrospection.builder(true).tokenType("Bearer").scope("project:read").scope("project:write").subject("usr_1").expiresAt(Instant.now().plusSeconds(60));
    }

    private static ResolvedSubject user(Set<String> scopes, List<String> roles) {
        return new ResolvedSubject(ResolvedSubject.Kind.OAUTH, "usr_1", false, "spa-app-a", "auth-1", "interactive", scopes, roles, Instant.now().plusSeconds(60));
    }

    @Test
    void scopesAndRolesAreTheCurrentOnesNotTheOnesAtIssuance() {
        var a = augmenter(answer(accessToken().build()), Optional.of(user(Set.of("project:read"), List.of("VIEWER"))));
        var out = (OAuth2TokenIntrospectionAuthenticationToken) a.authenticate(mock(Authentication.class));
        assertThat(out.getTokenClaims().isActive()).isTrue();
        assertThat(out.getTokenClaims().getScopes()).containsExactly("project:read");
        assertThat(out.getTokenClaims().getClaims().get("roles")).isEqualTo(List.of("VIEWER"));
        assertThat(out.getTokenClaims().getSubject()).isEqualTo("usr_1");
    }

    @Test
    void aSourceThatCanNoLongerBeResolvedIsInactive() {
        var a = augmenter(answer(accessToken().build()), Optional.empty());
        assertThat(((OAuth2TokenIntrospectionAuthenticationToken) a.authenticate(mock(Authentication.class))).getTokenClaims().isActive()).isFalse();
    }

    @Test
    void inactiveAnswersAndNonAccessTokensPassThroughUntouched() {
        var inactive = answer(OAuth2TokenIntrospection.builder().build());
        assertThat(augmenter(inactive, Optional.of(user(Set.of(), List.of()))).authenticate(mock(Authentication.class))).isSameAs(inactive);
        var refresh = answer(OAuth2TokenIntrospection.builder(true).scope("project:read").build());       // no token_type: a refresh token
        assertThat(augmenter(refresh, Optional.empty()).authenticate(mock(Authentication.class))).isSameAs(refresh);
    }
}
