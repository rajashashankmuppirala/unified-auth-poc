package com.shashank.unifiedauth.authserver.tokens;

import com.shashank.unifiedauth.authserver.identity.PermissionModel;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Scope rule at issuance (FR-061, G-05): issued = requested ∩ client registration ∩ (user permissions ∪ sign-in scopes).
 * A scope outside the client registration is not narrowed away here: it is left for the framework to refuse with
 * invalid_scope, so the refusal is explicit and never silent.
 */
public final class IssuanceScopePolicy {

    private IssuanceScopePolicy() { }

    /** true when every requested scope is in the client's registration (otherwise the framework must refuse) */
    public static boolean withinRegistration(Collection<String> requested, Collection<String> clientScopes) {
        return clientScopes.containsAll(requested);
    }

    public static Set<String> narrow(Collection<String> requested, Collection<String> clientScopes, Collection<String> userRoles) {
        Set<String> allowed = new LinkedHashSet<>(PermissionModel.scopesFor(userRoles));
        allowed.addAll(PermissionModel.SIGN_IN_SCOPES);
        Set<String> out = new LinkedHashSet<>();
        for (String s : requested) {
            if (clientScopes.contains(s) && allowed.contains(s)) out.add(s);
        }
        return out;
    }
}
