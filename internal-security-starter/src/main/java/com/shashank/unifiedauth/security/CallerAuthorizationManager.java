package com.shashank.unifiedauth.security;

import java.util.function.Supplier;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

/** Checks consistency of the caller and actor claims on an already-validated internal bearer token. */
public class CallerAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    public AuthorizationManager<RequestAuthorizationContext> forCaller(String clientId) {
        return (authentication, context) -> {
            Authentication candidate = authentication.get();
            return new AuthorizationDecision(candidate instanceof PlatformAuthenticationToken token
                    && clientId.equals(token.platformPrincipal().clientId())
                    && authorize(() -> token, context).isGranted());
        };
    }

    @Override
    public AuthorizationResult authorize(Supplier<? extends Authentication> authentication, RequestAuthorizationContext context) {
        if (!(authentication.get() instanceof PlatformAuthenticationToken token) || !token.isAuthenticated()) {
            return new AuthorizationDecision(false);
        }
        PlatformPrincipal principal = token.platformPrincipal();
        return new AuthorizationDecision((principal.actor() == null || principal.actor().equals(principal.clientId()))
                && token.getToken().getClaim("cnf") == null);
    }
}
