package com.shashank.unifiedauth.gateway.cache;

import com.shashank.unifiedauth.gateway.audit.GatewayEvents;
import com.shashank.unifiedauth.gateway.exchange.TokenExchanger;
import com.shashank.unifiedauth.gateway.metrics.ExchangeMetrics;
import com.shashank.unifiedauth.gateway.principal.GatewayAuthentication;
import com.shashank.unifiedauth.gateway.route.RouteProperties;
import java.util.function.Supplier;

/**
 * The cache in front of the real exchange (T166, T167). Order of events for EVERY request, with no exceptions:
 * <ol>
 *   <li>the source credential is revalidated at the Authorization Server (failure: 401 or 503, nothing cached is used, nothing external is forwarded);</li>
 *   <li>the key is built from the fingerprint, subject, audience, scopes, the permissions just returned, actor and certificate context;</li>
 *   <li>on a hit the cached internal token is returned and no exchange happens; on a miss the real exchange runs once and its result is stored.</li>
 * </ol>
 * A failed exchange throws the same {@code UpstreamFailure} as without the cache and stores nothing. Delegation (Service A to Service B) is not cached here or anywhere.
 */
public final class CachingTokenExchanger implements TokenExchanger {

    private final TokenExchanger delegate;
    private final SourceRevalidator revalidator;
    private final TokenCache cache;
    private final CredentialFingerprint fingerprints;
    private final String actor;
    private final Supplier<String> bindingContext;
    private final GatewayEvents events;
    private final ExchangeMetrics metrics;

    public CachingTokenExchanger(TokenExchanger delegate, SourceRevalidator revalidator, TokenCache cache, CredentialFingerprint fingerprints, String actor, Supplier<String> bindingContext,
                                 GatewayEvents events, ExchangeMetrics metrics) {
        this.delegate = delegate;
        this.revalidator = revalidator;
        this.cache = cache;
        this.fingerprints = fingerprints;
        this.actor = actor;
        this.bindingContext = bindingContext;
        this.events = events;
        this.metrics = metrics;
    }

    @Override
    public Result exchange(GatewayAuthentication authentication, RouteProperties.Route route) {
        SourceRevalidator.Current current = revalidator.revalidate(authentication);                 // 1. always, before any lookup
        TokenCacheKey key = TokenCacheKey.of(fingerprints, authentication, route, TokenCacheKey.permissionsHash(current.scopes(), current.roles()), actor, bindingContext.get());
        TokenCache.Lookup lookup = cache.getOrLoad(key, () -> delegate.exchange(authentication, route));   // 2 and 3
        String principal = authentication.gatewayPrincipal().id();
        metrics.cache(lookup.hit() ? "hit" : "miss");
        events.cache(lookup.hit() ? "hit" : "miss", authentication.gatewayPrincipal().mechanism().text(), principal, route.audience());
        return lookup.result();
    }
}
