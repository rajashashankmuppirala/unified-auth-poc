package com.shashank.unifiedauth.authserver.identity;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * Role to scope map exactly as docs/architecture/matrices.md (T030, FR-027). A role never widens a narrower
 * credential: callers intersect this set with the credential's scopes.
 */
public final class PermissionModel {

    public static final String PROJECT_READ = "project:read";
    public static final String PROJECT_WRITE = "project:write";
    public static final String PROJECT_ADMIN = "project:admin";
    public static final String REPORT_READ = "report:read";
    public static final String REPORT_GENERATE = "report:generate";
    public static final String REPORT_ADMIN = "report:admin";
    public static final String REPORT_SYSTEM = "report:system";
    public static final String PAT_MANAGE = "pat:manage";
    public static final String IDENTITY_ADMIN = "identity:admin";

    /** OIDC sign-in scopes: allowed for every user, never part of internal tokens, never on a PAT. */
    public static final Set<String> SIGN_IN_SCOPES = Set.of("openid", "profile");

    private static final Map<String, Set<String>> ROLE_SCOPES = Map.of(
            "USER", Set.of(PROJECT_READ, PROJECT_WRITE, REPORT_READ, REPORT_GENERATE, PAT_MANAGE),
            "VIEWER", Set.of(PROJECT_READ, REPORT_READ, PAT_MANAGE),
            "ADMIN", Set.of(PROJECT_READ, PROJECT_WRITE, PROJECT_ADMIN, REPORT_READ, REPORT_GENERATE, REPORT_ADMIN, PAT_MANAGE, IDENTITY_ADMIN));

    private static final Set<String> MACHINE_ONLY = Set.of(REPORT_SYSTEM);
    private static final Set<String> PAT_FORBIDDEN = Set.of(REPORT_SYSTEM, PAT_MANAGE, IDENTITY_ADMIN);

    private PermissionModel() { }

    /** Effective permissions of a user holding these roles (unknown roles grant nothing). */
    public static Set<String> scopesFor(Collection<String> roles) {
        Set<String> out = new LinkedHashSet<>();
        for (String role : roles) out.addAll(ROLE_SCOPES.getOrDefault(role, Set.of()));
        return out;
    }

    public static Set<String> allHumanScopes() {
        return scopesFor(ROLE_SCOPES.keySet());
    }

    /** true for scopes only a machine client may hold (never a human role, never a PAT). */
    public static boolean isMachineOnly(String scope) {
        return MACHINE_ONLY.contains(scope);
    }

    /** true for scopes that must never be placed on a PAT. */
    public static boolean isPatForbidden(String scope) {
        return PAT_FORBIDDEN.contains(scope);
    }

    public static boolean isSignInScope(String scope) {
        return SIGN_IN_SCOPES.contains(scope);
    }
}
