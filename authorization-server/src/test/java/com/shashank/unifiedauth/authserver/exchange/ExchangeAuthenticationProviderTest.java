package com.shashank.unifiedauth.authserver.exchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;

/** T055 with an injected clock: check order, lifetime cap, no refresh token, missing source refused. */
class ExchangeAuthenticationProviderTest {

    static final Instant NOW = Instant.parse("2026-12-09T12:00:00Z");
    static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    static final String AT = ExchangeAuthenticationConverter.ACCESS_TOKEN_TYPE;

    @org.junit.jupiter.api.BeforeEach
    void serverContext() {
        org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder.setContext(new org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContext() {
            public String getIssuer() { return "https://auth.uagp.test:9000"; }
            public org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings getAuthorizationServerSettings() { return org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings.builder().issuer(getIssuer()).build(); }
        });
    }

    @org.junit.jupiter.api.AfterEach
    void clearContext() { org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder.resetContext(); }

    final AtomicReference<OAuth2TokenContext> seen = new AtomicReference<>();
    final OAuth2TokenGenerator<Jwt> generator = ctx -> {
        seen.set(ctx);
        return Jwt.withTokenValue("generated").header("alg", "RS256").subject("x").issuedAt(NOW).expiresAt(NOW.plusSeconds(60)).build();
    };

    static RegisteredClient client(String id, boolean exchange) {
        RegisteredClient.Builder b = RegisteredClient.withId(id).clientId(id).clientAuthenticationMethod(ClientAuthenticationMethod.TLS_CLIENT_AUTH).scope("project:read");
        b.authorizationGrantType(exchange ? AuthorizationGrantType.TOKEN_EXCHANGE : AuthorizationGrantType.CLIENT_CREDENTIALS);
        return b.build();
    }

    ExchangeAuthenticationProvider provider(Optional<ResolvedSubject> subject) throws Exception {
        SubjectResolver resolver = new SubjectResolver() {
            public ResolvedSubject.Kind kind() { return ResolvedSubject.Kind.OAUTH; }
            public Optional<ResolvedSubject> resolve(String t) { return t.equals("good") ? subject : Optional.empty(); }
        };
        return new ExchangeAuthenticationProvider(generator, List.of(resolver), new ExchangePolicy(ExchangeTestSupport.props()), 120, CLOCK);
    }

    OAuth2TokenExchangeAuthenticationToken request(RegisteredClient c, String token, String audience, Set<String> scopes) {
        var client = new OAuth2ClientAuthenticationToken(c, ClientAuthenticationMethod.TLS_CLIENT_AUTH, null);
        return new OAuth2TokenExchangeAuthenticationToken(AT, token, AT, client, null, null, Set.of(), Set.of(audience), scopes, java.util.Map.of());
    }

    ResolvedSubject alice(Instant exp) {
        return ExchangeTestSupport.user("usr_1", "interactive", Set.of("project:read", "report:read", "pat:manage"), List.of("USER"), exp);
    }

    private String code(Throwable t) { return ((OAuth2AuthenticationException) t).getError().getErrorCode(); }

    @Test
    void issuesWithTheScopesAndAudienceOfThePolicyDecisionAndNoRefreshToken() throws Exception {
        var out = (OAuth2AccessTokenAuthenticationToken) provider(Optional.of(alice(NOW.plusSeconds(3600)))).authenticate(request(client("api-gateway", true), "good", "service-a", Set.of("project:read", "report:read")));
        assertThat(out.getRefreshToken()).isNull();
        assertThat(out.getAccessToken().getScopes()).containsExactlyInAnyOrder("project:read", "report:read");
        assertThat(out.getAdditionalParameters()).containsEntry("issued_token_type", AT);
        var grant = (OAuth2TokenExchangeAuthenticationToken) seen.get().getAuthorizationGrant();
        var decision = (ExchangeDecision) grant.getAdditionalParameters().get(ExchangeDecision.KEY);
        assertThat(decision.audience()).isEqualTo("service-a");
        assertThat(decision.exchangingClientId()).isEqualTo("api-gateway");
        assertThat(seen.get().getPrincipal().getName()).isEqualTo("usr_1");
    }

    @Test
    void lifetimeIsTheMinimumOfTheCapAndTheSubjectsExpiry() throws Exception {
        provider(Optional.of(alice(NOW.plusSeconds(3600)))).authenticate(request(client("api-gateway", true), "good", "service-a", Set.of("project:read")));
        assertThat(((ExchangeDecision) ((OAuth2TokenExchangeAuthenticationToken) seen.get().getAuthorizationGrant()).getAdditionalParameters().get(ExchangeDecision.KEY)).expiresAt()).isEqualTo(NOW.plusSeconds(120));
        provider(Optional.of(alice(NOW.plusSeconds(30)))).authenticate(request(client("api-gateway", true), "good", "service-a", Set.of("project:read")));
        assertThat(((ExchangeDecision) ((OAuth2TokenExchangeAuthenticationToken) seen.get().getAuthorizationGrant()).getAdditionalParameters().get(ExchangeDecision.KEY)).expiresAt()).as("never longer than the subject token").isEqualTo(NOW.plusSeconds(30));
    }

    @Test
    void aSubjectThatIsAlreadyExpiredOrUnknownIsRefusedWithInvalidRequest() throws Exception {
        assertThatThrownBy(() -> provider(Optional.of(alice(NOW.minusSeconds(1)))).authenticate(request(client("api-gateway", true), "good", "service-a", Set.of("project:read")))).satisfies(t -> assertThat(code(t)).isEqualTo("invalid_request"));
        assertThatThrownBy(() -> provider(Optional.empty()).authenticate(request(client("api-gateway", true), "bad", "service-a", Set.of("project:read")))).satisfies(t -> assertThat(code(t)).isEqualTo("invalid_request"));
    }

    @Test
    void aClientNotRegisteredForExchangeIsRefusedBeforeTheSubjectIsLooked() throws Exception {
        assertThatThrownBy(() -> provider(Optional.of(alice(NOW.plusSeconds(3600)))).authenticate(request(client("service-b", false), "good", "service-a", Set.of("project:read")))).satisfies(t -> assertThat(code(t)).isEqualTo("unauthorized_client"));
        assertThat(seen.get()).as("no token generated").isNull();
    }

    @Test
    void policyRefusalsProduceNoToken() throws Exception {
        assertThatThrownBy(() -> provider(Optional.of(alice(NOW.plusSeconds(3600)))).authenticate(request(client("api-gateway", true), "good", "service-a", Set.of("project:admin")))).satisfies(t -> assertThat(code(t)).isEqualTo("invalid_scope"));
        assertThatThrownBy(() -> provider(Optional.of(alice(NOW.plusSeconds(3600)))).authenticate(request(client("api-gateway", true), "good", "service-z", Set.of("project:read")))).satisfies(t -> assertThat(code(t)).isEqualTo("invalid_target"));
        assertThat(seen.get()).isNull();
    }
}
