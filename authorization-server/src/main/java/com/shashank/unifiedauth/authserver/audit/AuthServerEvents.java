package com.shashank.unifiedauth.authserver.audit;

import com.shashank.unifiedauth.security.SecurityEventLogger;

/**
 * Structured audit events of the Authorization Server (T169, FR-049). One line each, fixed keys (event, outcome, service, requestId, principal, detail), values sanitised and any
 * credential-looking text redacted by the shared logger, so no secret can reach the log through a field. Callers pass identifiers and counts only: never a token, a PAT or a secret.
 */
public final class AuthServerEvents {

    private static final SecurityEventLogger LOG = new SecurityEventLogger("authorization-server");

    private AuthServerEvents() { }

    /** every event type this server emits, for the schema test */
    public static final java.util.Set<String> TYPES = java.util.Set.of("authentication", "user_status", "user_roles", "pat_created", "pat_revoked", "pat_validation", "token_revoked",
            "federated_account_created", "token_exchange", "delegation", "machine_token");

    public static void signIn(String outcome, String principal, String method) { LOG.event("authentication", outcome, principal, "method=" + method); }
    public static void userStatus(String outcome, String admin, String target) { LOG.event("user_status", outcome, target, "by=" + admin); }
    public static void userRoles(String admin, String target, String roles) { LOG.event("user_roles", "changed", target, "by=" + admin + " roles=" + roles); }
    public static void patCreated(String owner, String patId, int scopes) { LOG.event("pat_created", "created", owner, "pat=" + patId + " scopes=" + scopes); }
    public static void patRevoked(String actor, String patId, String how) { LOG.event("pat_revoked", "revoked", actor, "pat=" + patId + " by=" + how); }
    public static void patValidation(String outcome) { LOG.event("pat_validation", outcome, "-", "endpoint=introspection"); }
    public static void tokenRevoked(String clientId) { LOG.event("token_revoked", "revoked", "-", "client=" + clientId); }
    public static void federatedAccountCreated(String userId, String provider) { LOG.event("federated_account_created", "created", userId, "provider=" + provider); }
    public static void exchange(String outcome, String client, String principalType, String audience, String source, long millis) {
        LOG.event("token_exchange", outcome, "-", "client=" + client + " principalType=" + principalType + " audience=" + audience + " source=" + source + " durationMs=" + millis);
    }
    public static void delegation(String outcome, String actor, String principalId, String audience, long millis) {
        LOG.event("delegation", outcome, principalId, "actor=" + actor + " audience=" + audience + " durationMs=" + millis);
    }
    public static void machineToken(String client, String audience) { LOG.event("machine_token", "issued", client, "audience=" + audience + " principalType=machine"); }
}
