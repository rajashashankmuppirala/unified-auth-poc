package com.shashank.unifiedauth.authserver.tokens;

import com.shashank.unifiedauth.authserver.identity.PermissionModel;
import com.shashank.unifiedauth.authserver.identity.UserAccount;
import com.shashank.unifiedauth.authserver.identity.UserRepository;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;

/**
 * External access-token profiles A (human) and B (machine) per docs/architecture/token-claims.md (T036, FR-057):
 * header {@code typ=at+jwt}; {@code aud=gateway-api}; {@code client_id}; {@code token_use=external};
 * {@code principal_type}; {@code auth_method}; {@code roles} for humans; scope limited to the user's permissions.
 * Token-exchange grants are not handled here (internal profiles arrive in Phase 2). ID tokens are untouched.
 */
public class ExternalTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

    public static final String EXTERNAL_AUDIENCE = "gateway-api";

    private final UserRepository users;

    public ExternalTokenCustomizer(UserRepository users) {
        this.users = users;
    }

    @Override
    public void customize(JwtEncodingContext ctx) {
        if (!OAuth2TokenType.ACCESS_TOKEN.equals(ctx.getTokenType())) return;
        AuthorizationGrantType grant = ctx.getAuthorizationGrantType();
        if (AuthorizationGrantType.TOKEN_EXCHANGE.equals(grant)) return;
        if (ctx.getRegisteredClient().getClientAuthenticationMethods().contains(org.springframework.security.oauth2.core.ClientAuthenticationMethod.TLS_CLIENT_AUTH)) return;   // workloads get internal profiles

        ctx.getJwsHeader().type("at+jwt");
        // persisted with the authorization: only collection types on the Jackson allow-list (never List.of / Map.of), see spike 4a
        ctx.getClaims().audience(new ArrayList<>(List.of(EXTERNAL_AUDIENCE)));
        ctx.getClaims().claim("client_id", ctx.getRegisteredClient().getClientId());
        ctx.getClaims().claim("token_use", "external");

        if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(grant)) {
            ctx.getClaims().claim("principal_type", "machine");
            ctx.getClaims().claim("auth_method", "client_credentials");
            return;   // subject is the client id; scopes are limited by the registration, which the framework enforces
        }
        String userId = ctx.getPrincipal().getName();
        UserAccount user = users.findById(userId).orElseThrow(() -> denied("unknown user"));
        if (!user.enabled()) throw denied("user is disabled");
        List<String> roles = users.rolesOf(userId);
        Set<String> scopes = IssuanceScopePolicy.narrow(ctx.getAuthorizedScopes(), ctx.getRegisteredClient().getScopes(), roles);
        ctx.getClaims().subject(userId);
        ctx.getClaims().claim("principal_type", "user");
        ctx.getClaims().claim("auth_method", "interactive");
        ctx.getClaims().claim("roles", new ArrayList<>(roles));
        ctx.getClaims().claim("scope", new LinkedHashSet<>(scopes));
        scopes.stream().filter(PermissionModel::isMachineOnly).findAny().ifPresent(s -> { throw denied("machine-only scope on a human token"); });
    }

    private static OAuth2AuthenticationException denied(String why) {
        return new OAuth2AuthenticationException(new OAuth2Error("access_denied", why, null));
    }
}
