package com.shashank.unifiedauth.authserver.exchange;

import java.time.Instant;
import java.util.List;
import java.util.Set;

/**
 * What the Authorization Server established about a subject token from its OWN records (never from the caller):
 * who it is, how they authenticated, what they hold, and when the credential stops being valid.
 */
public record ResolvedSubject(Kind kind, String principalId, boolean machine, String originClientId, String sourceRef, String authMethod,
                              Set<String> scopes, List<String> roles, Instant expiresAt,
                              String audience, String priorActor, String sourceType) {

    /** OAUTH and PAT are what the Gateway may exchange; INTERNAL is a Gateway-obtained internal token a service presents for delegation (FR-056). */
    public enum Kind { OAUTH, PAT, INTERNAL }

    public ResolvedSubject(Kind kind, String principalId, boolean machine, String originClientId, String sourceRef, String authMethod,
                           Set<String> scopes, List<String> roles, Instant expiresAt) {
        this(kind, principalId, machine, originClientId, sourceRef, authMethod, scopes, roles, expiresAt, null, null, null);
    }

    public boolean interactive() { return "interactive".equals(authMethod); }
}
