package com.shashank.unifiedauth.security;

import java.util.List;
import java.util.Set;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * The validated identity a service sees. Built only from a token that passed every validator; never from a header or parameter.
 * {@code toString} omits scopes' source token and any credential.
 */
public record PlatformPrincipal(String id, Type type, String clientId, String actor, Set<String> scopes, List<String> roles, String audience,
                                String authMethod, String sourceType, String sourceRef, boolean certificateBound) {

    public enum Type { USER, MACHINE }

    public boolean isUser() { return type == Type.USER; }
    public boolean isMachine() { return type == Type.MACHINE; }
    public boolean hasRole(String role) { return roles.contains(role); }
    public boolean hasScope(String scope) { return scopes.contains(scope); }

    @SuppressWarnings("unchecked")
    public static PlatformPrincipal from(Jwt jwt) {
        Type type = "machine".equals(jwt.getClaimAsString("principal_type")) ? Type.MACHINE : Type.USER;
        Object act = jwt.getClaim("act");
        String actor = act instanceof java.util.Map<?, ?> m && m.get("sub") instanceof String s ? s : null;
        List<String> scope = jwt.getClaimAsStringList("scope");
        List<String> roles = jwt.getClaimAsStringList("roles");
        return new PlatformPrincipal(jwt.getSubject(), type, jwt.getClaimAsString("client_id"), actor, scope == null ? Set.of() : Set.copyOf(scope),
                roles == null ? List.of() : List.copyOf(roles), jwt.getAudience().get(0), jwt.getClaimAsString("auth_method"), jwt.getClaimAsString("source_type"),
                jwt.getClaimAsString("source_ref"), jwt.getClaim("cnf") != null);
    }

    @Override
    public String toString() {
        return "PlatformPrincipal[" + type + " " + id + " via " + clientId + "]";
    }
}
