package com.shashank.unifiedauth.authserver.exchange;

import com.shashank.unifiedauth.authserver.identity.PermissionModel;
import com.shashank.unifiedauth.authserver.identity.UserAccount;
import com.shashank.unifiedauth.authserver.identity.UserRepository;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Component;

/**
 * Subject tokens that are external OAuth access tokens this server issued. Everything is read from the stored authorization:
 * a revoked or expired token is no longer active there. For a human, the CURRENT role permissions are applied again, so a
 * permission removed after issuance is already gone (FR-063).
 */
@Component
public class OAuthSubjectResolver implements SubjectResolver {

    private final OAuth2AuthorizationService authorizations;
    private final UserRepository users;
    private final RegisteredClientRepository clients;

    public OAuthSubjectResolver(OAuth2AuthorizationService authorizations, UserRepository users, RegisteredClientRepository clients) {
        this.authorizations = authorizations;
        this.users = users;
        this.clients = clients;
    }

    @Override
    public ResolvedSubject.Kind kind() { return ResolvedSubject.Kind.OAUTH; }

    @Override
    public Optional<ResolvedSubject> resolve(String subjectToken) {
        OAuth2Authorization authorization = authorizations.findByToken(subjectToken, OAuth2TokenType.ACCESS_TOKEN);
        if (authorization == null) return Optional.empty();
        return fromAuthorization(authorization, subjectToken);
    }

    /** the stored authorization a delegated token came from, judged afresh (revoked, expired, owner disabled, permissions changed: all refuse) */
    public Optional<ResolvedSubject> resolveById(String authorizationId) {
        OAuth2Authorization authorization = authorizations.findById(authorizationId);
        if (authorization == null || authorization.getAccessToken() == null) return Optional.empty();
        return fromAuthorization(authorization, authorization.getAccessToken().getToken().getTokenValue());
    }

    private Optional<ResolvedSubject> fromAuthorization(OAuth2Authorization authorization, String subjectToken) {
        OAuth2Authorization.Token<OAuth2AccessToken> token = authorization.getAccessToken();
        if (token == null || !token.isActive() || !subjectToken.equals(token.getToken().getTokenValue())) return Optional.empty();
        var claims = token.getClaims();
        if (claims == null) return Optional.empty();
        // classification and audience: only external tokens addressed to the Gateway may be exchanged
        if (!"external".equals(claims.get("token_use")) || !hasAudience(claims.get("aud"), "gateway-api")) return Optional.empty();
        Instant exp = token.getToken().getExpiresAt();
        if (exp == null) return Optional.empty();
        Set<String> held = new HashSet<>(token.getToken().getScopes());
        String principalId = authorization.getPrincipalName();
        String originClient = String.valueOf(claims.get("client_id"));
        if ("machine".equals(claims.get("principal_type"))) {
            if (clients.findByClientId(principalId) == null) return Optional.empty();       // the machine client must still exist
            return Optional.of(new ResolvedSubject(ResolvedSubject.Kind.OAUTH, principalId, true, originClient, authorization.getId(), "client_credentials", held, List.of(), exp));
        }
        Optional<UserAccount> user = users.findById(principalId);
        if (user.isEmpty() || !user.get().enabled()) return Optional.empty();                // disabled owner: refused at once
        List<String> roles = users.rolesOf(principalId);
        Set<String> permitted = new HashSet<>(PermissionModel.scopesFor(roles));
        held.retainAll(permitted);                                                            // current permissions, not the ones at issuance
        String authMethod = String.valueOf(claims.get("auth_method"));
        return Optional.of(new ResolvedSubject(ResolvedSubject.Kind.OAUTH, principalId, false, originClient, authorization.getId(), authMethod, held, roles, exp));
    }

    private static boolean hasAudience(Object aud, String expected) {
        return aud instanceof java.util.Collection<?> c ? c.size() == 1 && c.contains(expected) : expected.equals(aud);
    }
}
