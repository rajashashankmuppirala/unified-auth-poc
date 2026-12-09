package com.shashank.unifiedauth.gateway.security;

import com.shashank.unifiedauth.gateway.principal.GatewayAuthentication;
import com.shashank.unifiedauth.gateway.principal.GatewayPrincipal;
import java.util.List;
import java.util.Set;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

/** Validated external JWT to {@link GatewayAuthentication}. Authorities are informational; route decisions use {@link RouteAuthorizationManager}. */
public class GatewayJwtAuthenticationConverter implements Converter<Jwt, GatewayAuthentication> {

    @Override
    public GatewayAuthentication convert(Jwt jwt) {
        List<String> scope = jwt.getClaimAsStringList("scope");
        List<String> roles = jwt.getClaimAsStringList("roles");
        GatewayPrincipal.Type type = "machine".equals(jwt.getClaimAsString("principal_type")) ? GatewayPrincipal.Type.MACHINE : GatewayPrincipal.Type.USER;
        GatewayPrincipal p = new GatewayPrincipal(jwt.getSubject(), type, jwt.getClaimAsString("client_id"), GatewayPrincipal.Mechanism.JWT, jwt.getId(),
                scope == null ? Set.of() : Set.copyOf(scope), roles == null ? List.of() : List.copyOf(roles), jwt.getClaimAsString("auth_method"), jwt.getClaimAsString("tenant"));
        return new GatewayAuthentication(p, jwt.getTokenValue(), (scope == null ? List.<String>of() : scope).stream().map(s -> new SimpleGrantedAuthority("SCOPE_" + s)).toList());
    }
}
