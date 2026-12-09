package com.shashank.unifiedauth.security;

import java.util.Collection;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

/** A validated internal token, its authorities (own scopes and roles only), and the {@link PlatformPrincipal}. */
public class PlatformAuthenticationToken extends JwtAuthenticationToken {

    private final transient PlatformPrincipal platformPrincipal;

    public PlatformAuthenticationToken(Jwt jwt, Collection<? extends GrantedAuthority> authorities, PlatformPrincipal principal) {
        super(jwt, authorities, principal.id());
        this.platformPrincipal = principal;
    }

    public PlatformPrincipal platformPrincipal() { return platformPrincipal; }
}
