package com.shashank.unifiedauth.authserver.exchange;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;

/**
 * RFC 8693 exchange (T055). Replaces the built-in provider and reuses the framework's own token generator, so default customizers
 * (such as certificate confirmation) still apply. Order of checks follows matrices.md: client, grant, subject resolves and is active,
 * classification, audience, principal enabled, source not revoked, policy intersection, lifetime = min(now + ttl, subject expiry).
 */
public class ExchangeAuthenticationProvider implements AuthenticationProvider {

    private static final Logger log = LoggerFactory.getLogger(ExchangeAuthenticationProvider.class);

    private final OAuth2TokenGenerator<?> generator;
    private final List<SubjectResolver> resolvers;
    private final ExchangePolicy policy;
    private final long ttlSeconds;
    private final Clock clock;

    public ExchangeAuthenticationProvider(OAuth2TokenGenerator<?> generator, List<SubjectResolver> resolvers, ExchangePolicy policy, long ttlSeconds, Clock clock) {
        this.generator = generator;
        this.resolvers = List.copyOf(resolvers);
        this.policy = policy;
        this.ttlSeconds = ttlSeconds;
        this.clock = clock;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        long started = System.nanoTime();
        String[] seen = {"-", "-", "-", "-"};      // client, principal type, audience, source kind: filled in as they become known, so a refusal is described by what was established
        try {
            return exchange(authentication, seen, started);
        } catch (AuthenticationException e) {
            com.shashank.unifiedauth.authserver.audit.AuthServerEvents.exchange("refused", seen[0], seen[1], seen[2], seen[3], (System.nanoTime() - started) / 1_000_000);
            throw e;
        }
    }

    private Authentication exchange(Authentication authentication, String[] seen, long started) {
        OAuth2TokenExchangeAuthenticationToken request = (OAuth2TokenExchangeAuthenticationToken) authentication;
        if (!(request.getPrincipal() instanceof OAuth2ClientAuthenticationToken client) || !client.isAuthenticated() || client.getRegisteredClient() == null) {
            throw ExchangeErrors.unauthorizedClient("Client is not authenticated");
        }
        var registered = client.getRegisteredClient();
        seen[0] = registered.getClientId();
        if (!registered.getAuthorizationGrantTypes().contains(AuthorizationGrantType.TOKEN_EXCHANGE)) throw ExchangeErrors.unauthorizedClient("Client may not exchange tokens");
        ResolvedSubject.Kind kind = request.getSubjectTokenType().equals(ExchangeAuthenticationConverter.PAT_TOKEN_TYPE) ? ResolvedSubject.Kind.PAT : ResolvedSubject.Kind.OAUTH;
        ResolvedSubject subject = resolve(kind, request.getSubjectToken(), registered.getClientId()).orElseThrow(() -> ExchangeErrors.invalidRequest("Subject token is not acceptable"));
        String audience = request.getAudiences().iterator().next();
        seen[1] = subject.machine() ? "machine" : "user"; seen[2] = audience; seen[3] = subject.kind().name().toLowerCase();
        ExchangePolicy.Decision decision = policy.evaluate(registered.getClientId(), subject, audience, request.getScopes());
        Instant now = clock.instant();
        Instant expiresAt = now.plus(Duration.ofSeconds(ttlSeconds));
        if (subject.expiresAt().isBefore(expiresAt)) expiresAt = subject.expiresAt();
        if (!expiresAt.isAfter(now)) throw ExchangeErrors.invalidRequest("Subject token is not acceptable");
        ExchangeDecision exchange = new ExchangeDecision(decision.audience(), new LinkedHashSet<>(decision.scopes()), subject, registered.getClientId(), expiresAt);
        OAuth2TokenExchangeAuthenticationToken grant = new OAuth2TokenExchangeAuthenticationToken(request.getRequestedTokenType(), request.getSubjectToken(),
                request.getSubjectTokenType(), client, null, null, Set.of(), Set.of(audience), exchange.scopes(), Map.of(ExchangeDecision.KEY, exchange));
        OAuth2TokenContext context = DefaultOAuth2TokenContext.builder().registeredClient(registered)
                .principal(new UsernamePasswordAuthenticationToken(subject.principalId(), null, List.of()))
                .authorizationServerContext(AuthorizationServerContextHolder.getContext())
                .authorizedScopes(exchange.scopes()).tokenType(OAuth2TokenType.ACCESS_TOKEN)
                .authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE).authorizationGrant(grant).build();
        Object generated = generator.generate(context);
        if (!(generated instanceof Jwt jwt)) throw new org.springframework.security.oauth2.core.OAuth2AuthenticationException(OAuth2ErrorCodes.SERVER_ERROR);
        OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, jwt.getTokenValue(), jwt.getIssuedAt(), jwt.getExpiresAt(), exchange.scopes());
        log.info("Exchanged for audience {} (subject kind {}, principal type {})", audience, kind, subject.machine() ? "machine" : "user");
        long millis = (System.nanoTime() - started) / 1_000_000;
        if (subject.kind() == ResolvedSubject.Kind.INTERNAL) com.shashank.unifiedauth.authserver.audit.AuthServerEvents.delegation("issued", registered.getClientId(), subject.principalId(), audience, millis);
        else com.shashank.unifiedauth.authserver.audit.AuthServerEvents.exchange("issued", registered.getClientId(), subject.machine() ? "machine" : "user", audience, subject.kind().name().toLowerCase(), millis);
        return new OAuth2AccessTokenAuthenticationToken(registered, client, accessToken, null, Map.of("issued_token_type", ExchangeAuthenticationConverter.ACCESS_TOKEN_TYPE));
    }

    /** external access tokens first; a token this server stored nothing for may be a Gateway-obtained internal token presented for delegation */
    private java.util.Optional<ResolvedSubject> resolve(ResolvedSubject.Kind kind, String token, String clientId) {
        SubjectResolver primary = resolvers.stream().filter(r -> r.kind() == kind).findFirst().orElseThrow(() -> ExchangeErrors.invalidRequest("Unsupported subject_token_type"));
        java.util.Optional<ResolvedSubject> found = primary.resolve(token);
        if (found.isPresent() || kind != ResolvedSubject.Kind.OAUTH || !policy.mayDelegate(clientId)) return found;
        return resolvers.stream().filter(r -> r.kind() == ResolvedSubject.Kind.INTERNAL).findFirst().flatMap(r -> r.resolve(token));
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return OAuth2TokenExchangeAuthenticationToken.class.isAssignableFrom(authentication);
    }
}
