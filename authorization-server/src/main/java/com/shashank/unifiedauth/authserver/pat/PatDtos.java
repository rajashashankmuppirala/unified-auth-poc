package com.shashank.unifiedauth.authserver.pat;

import java.time.Instant;
import java.util.List;

/** API shapes (contracts/identity-api.yaml). No hash, no secret; the lookup id is the documented non-secret reference. */
public final class PatDtos {
    private PatDtos() { }

    public record PatCreate(String name, List<String> scopes, Instant expiresAt) { }

    public record PatMetadata(String id, String userId, String name, String lookupId, List<String> scopes, Instant createdAt, Instant expiresAt, Instant lastUsedAt, Instant revokedAt, String status) {
        static PatMetadata of(PersonalAccessToken p, PatStatus status) {
            return new PatMetadata(p.id(), p.userId(), p.name(), p.lookupId(), p.scopes(), p.createdAt(), p.expiresAt(), p.lastUsedAt(), p.revokedAt(), status.name());
        }
    }

    /** returned once, on creation only */
    public record PatCreated(String id, String userId, String name, String lookupId, List<String> scopes, Instant createdAt, Instant expiresAt, Instant lastUsedAt, Instant revokedAt, String status, String token) { }

    public record RolesUpdate(List<String> roles) { }
}
