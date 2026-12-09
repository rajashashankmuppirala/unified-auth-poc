package com.shashank.unifiedauth.security;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Authorities come only from the scopes this service lists in {@code own-scopes} (FR-067, ADR-0016): a scope that merely travels in the token
 * for delegation grants nothing here. Roles map to {@code ROLE_*}.
 */
public class PlatformJwtAuthenticationConverter implements Converter<Jwt, AbstractAuthenticationToken> {

    private final Set<String> ownScopes;

    public PlatformJwtAuthenticationConverter(Set<String> ownScopes) {
        this.ownScopes = Set.copyOf(ownScopes);
    }

    @Override
    public AbstractAuthenticationToken convert(Jwt jwt) {
        PlatformPrincipal principal = PlatformPrincipal.from(jwt);
        List<GrantedAuthority> authorities = new ArrayList<>();
        for (String s : principal.scopes()) if (ownScopes.contains(s)) authorities.add(new SimpleGrantedAuthority("SCOPE_" + s));
        for (String r : principal.roles()) authorities.add(new SimpleGrantedAuthority("ROLE_" + r));
        return new PlatformAuthenticationToken(jwt, authorities, principal);
    }
}
