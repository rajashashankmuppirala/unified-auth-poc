package com.shashank.unifiedauth.gateway.cache;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** The internal-token cache (Phase 8, FR-045). DISABLED by default; bounded; entries leave {@code expiryMargin} before the token does. */
@ConfigurationProperties("uagp.token-cache")
public record CacheProperties(@DefaultValue("false") boolean enabled, @DefaultValue("1000") int maxEntries, @DefaultValue("10s") Duration expiryMargin) {
    public CacheProperties {
        if (maxEntries < 1 || maxEntries > 100_000) throw new IllegalArgumentException("uagp.token-cache.max-entries must be 1..100000");
        if (expiryMargin.isNegative() || expiryMargin.compareTo(Duration.ofSeconds(60)) > 0) throw new IllegalArgumentException("uagp.token-cache.expiry-margin must be 0..60s");
    }
}
