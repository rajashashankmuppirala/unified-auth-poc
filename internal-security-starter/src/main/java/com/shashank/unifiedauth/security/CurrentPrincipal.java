package com.shashank.unifiedauth.security;

import java.util.Optional;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

/** The current request's validated principal, for controllers and access policies. */
public final class CurrentPrincipal {
    private CurrentPrincipal() { }

    public static Optional<PlatformPrincipal> find() {
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        return a instanceof PlatformAuthenticationToken t ? Optional.of(t.platformPrincipal()) : Optional.empty();
    }

    public static PlatformPrincipal require() {
        return find().orElseThrow(() -> new IllegalStateException("No validated principal on this request"));
    }
}
