package com.shashank.unifiedauth.authserver.pat;

import java.time.Instant;
import java.util.List;

/** A stored PAT. The secret is never here: only its keyed hash, which is not part of this record either. Status is derived from time and revocation. */
public record PersonalAccessToken(String id, String userId, String name, String lookupId, List<String> scopes, String tenant, Instant createdAt, Instant expiresAt,
                                  Instant lastUsedAt, Instant revokedAt, String revokedBy) {

    public PatStatus status(Instant now) { return PatStatus.of(this, now); }
}
