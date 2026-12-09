package com.shashank.unifiedauth.gateway.principal;

import java.util.Collection;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;

/** An authenticated external credential. {@code getCredentials()} is the raw token and is never printed. */
public class GatewayAuthentication extends AbstractAuthenticationToken {

    private final transient GatewayPrincipal principal;
    private final transient String credential;

    public GatewayAuthentication(GatewayPrincipal principal, String credential, Collection<? extends GrantedAuthority> authorities) {
        super(authorities);
        this.principal = principal;
        this.credential = credential;
        setAuthenticated(true);
    }

    @Override public Object getPrincipal() { return principal; }
    @Override public Object getCredentials() { return credential; }
    public GatewayPrincipal gatewayPrincipal() { return principal; }
    @Override public String getName() { return principal.id(); }

    @Override
    public String toString() { return "GatewayAuthentication[" + principal.mechanism() + " " + principal.type() + " " + principal.id() + "]"; }

    @Override public void eraseCredentials() { /* the credential is final and needed by the exchange step of this request only */ }
}
