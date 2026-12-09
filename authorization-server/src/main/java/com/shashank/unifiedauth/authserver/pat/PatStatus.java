package com.shashank.unifiedauth.authserver.pat;

import java.time.Instant;

/** REVOKED once revoked_at is set; otherwise EXPIRED at or after expires_at; otherwise ACTIVE. Both terminal states are permanent. */
public enum PatStatus {
    ACTIVE, EXPIRED, REVOKED;

    public static PatStatus of(PersonalAccessToken t, Instant now) {
        if (t.revokedAt() != null) return REVOKED;
        return !now.isBefore(t.expiresAt()) ? EXPIRED : ACTIVE;
    }
}
