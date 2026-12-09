package com.shashank.unifiedauth.authserver.exchange;

import java.time.Instant;
import java.util.Set;

/** The validated outcome carried from the provider to the token customizer. Claims come only from here (token-claims.md). */
public record ExchangeDecision(String audience, Set<String> scopes, ResolvedSubject subject, String exchangingClientId, Instant expiresAt) {
    public static final String KEY = "uagp.exchange.decision";
}
