package com.shashank.unifiedauth.gateway.cache;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Expiry;
import com.github.benmanes.caffeine.cache.Ticker;
import com.nimbusds.jwt.SignedJWT;
import com.shashank.unifiedauth.gateway.exchange.TokenExchanger;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/**
 * Bounded in-memory cache of INTERNAL access tokens (T166, T168). Properties that matter:
 * <ul>
 *   <li>an entry leaves {@code margin} before the token's own expiry and is never kept past it; reads never extend its life;</li>
 *   <li>a failed exchange stores nothing (the loader's exception propagates);</li>
 *   <li>concurrent requests for ONE key trigger ONE exchange (the others wait for it); different keys do not wait for each other;</li>
 *   <li>the cache is a pure store: whether a request may use it at all is decided before the lookup (source revalidation) by the caller.</li>
 * </ul>
 * The time source is injected, so expiry can be tested without waiting.
 */
public final class TokenCache {

    private record Entry(TokenExchanger.Result result, Instant expiresAt) { }

    /** the outcome of a lookup: the token, and whether an exchange was needed to get it */
    public record Lookup(TokenExchanger.Result result, boolean hit) { }

    private final Cache<TokenCacheKey, Entry> cache;

    public TokenCache(int maxEntries, Duration margin, Clock clock, Ticker ticker) {
        this.cache = Caffeine.newBuilder().maximumSize(maxEntries).ticker(ticker).expireAfter(new Expiry<TokenCacheKey, Entry>() {
            private long remaining(Entry e) {
                Duration left = Duration.between(clock.instant(), e.expiresAt().minus(margin));
                return left.isNegative() ? 0 : left.toNanos();
            }
            @Override public long expireAfterCreate(TokenCacheKey key, Entry value, long currentTime) { return remaining(value); }
            @Override public long expireAfterUpdate(TokenCacheKey key, Entry value, long currentTime, long currentDuration) { return remaining(value); }
            @Override public long expireAfterRead(TokenCacheKey key, Entry value, long currentTime, long currentDuration) { return currentDuration; }   // a read never extends life
        }).build();
    }

    public Lookup getOrLoad(TokenCacheKey key, Supplier<TokenExchanger.Result> exchange) {
        AtomicBoolean loaded = new AtomicBoolean(false);
        Entry entry = cache.get(key, k -> {
            loaded.set(true);
            TokenExchanger.Result r = exchange.get();
            return new Entry(r, expiryOf(r.token()));
        });
        return new Lookup(entry.result(), !loaded.get());
    }

    /** a token whose expiry cannot be read is stored already expired (never reused) */
    static Instant expiryOf(String token) {
        try {
            var exp = SignedJWT.parse(token).getJWTClaimsSet().getExpirationTime();
            return exp == null ? Instant.EPOCH : exp.toInstant();
        } catch (Exception e) {
            return Instant.EPOCH;
        }
    }

    public long size() { cache.cleanUp(); return cache.estimatedSize(); }

    public void clear() { cache.invalidateAll(); }
}
