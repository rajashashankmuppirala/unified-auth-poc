package com.shashank.unifiedauth.gateway.cache;

import com.shashank.unifiedauth.gateway.principal.GatewayAuthentication;
import com.shashank.unifiedauth.gateway.route.RouteProperties;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * Everything that decides WHICH internal token a request may receive (FR-046, G-07, G-30). Two requests share an entry only if all of these are equal; a username alone is never a key.
 * There is no raw credential in here: only its fingerprint. The permissions hash is of what the Authorization Server says the source holds NOW, so a permission change makes a new key.
 *
 * @param credential    keyed fingerprint of the source credential (a PAT, an access token)
 * @param principal     subject identifier
 * @param audience      target audience
 * @param scopes        canonical (sorted, de-duplicated) scopes requested for the internal token
 * @param permissions   hash of the source's current effective scopes and roles
 * @param tenant        tenant context, or "-" when there is none
 * @param actor         the acting client (api-gateway)
 * @param binding       the certificate context the token will be bound to (thumbprint), or "-"
 */
public record TokenCacheKey(String credential, String principal, String audience, String scopes, String permissions, String tenant, String actor, String binding) {

    public static String canonical(Collection<String> scopes) { return String.join(" ", new TreeSet<>(scopes)); }

    public static String permissionsHash(Set<String> scopes, List<String> roles) {
        try {
            String text = canonical(scopes) + "|" + canonical(roles);
            return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static TokenCacheKey of(CredentialFingerprint fingerprints, GatewayAuthentication auth, RouteProperties.Route route, String permissions, String actor, String binding) {
        var p = auth.gatewayPrincipal();
        return new TokenCacheKey(fingerprints.of((String) auth.getCredentials()), p.id(), route.audience(), canonical(route.exchangeScopes()), permissions,
                p.tenant() == null || p.tenant().isBlank() ? "-" : p.tenant(), actor, binding == null || binding.isBlank() ? "-" : binding);
    }
}
