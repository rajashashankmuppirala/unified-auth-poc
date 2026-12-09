package com.shashank.unifiedauth.gateway.principal;

import java.util.List;
import java.util.Set;

/**
 * The authenticated caller as the Gateway sees it, from either mechanism (T075). The raw credential is NOT part of this record: it lives only in
 * {@link GatewayAuthentication#getCredentials()}, is excluded from every {@code toString}, and is read only by the exchange step.
 */
public record GatewayPrincipal(String id, Type type, String originClientId, Mechanism mechanism, String credentialRef, Set<String> scopes, List<String> roles, String authMethod, String tenant) {

    public enum Type { USER, MACHINE; public String text() { return name().toLowerCase(); } }
    public enum Mechanism { JWT, PAT; public String text() { return name().toLowerCase(); } }

    public boolean hasScope(String scope) { return scopes.contains(scope); }
}
