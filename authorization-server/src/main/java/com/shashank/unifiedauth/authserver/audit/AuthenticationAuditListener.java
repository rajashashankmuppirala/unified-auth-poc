package com.shashank.unifiedauth.authserver.audit;

import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.stereotype.Component;

/** A successful interactive sign-in is an audit event (FR-049). Only the account identifier and how the person signed in are recorded. */
@Component
public class AuthenticationAuditListener {

    @EventListener
    void onSuccess(AuthenticationSuccessEvent event) {
        var a = event.getAuthentication();
        if (!(a instanceof org.springframework.security.authentication.UsernamePasswordAuthenticationToken)) return;     // client authentication and tokens are audited where they happen
        Object p = a.getPrincipal();
        String id = p instanceof org.springframework.security.core.userdetails.UserDetails u ? u.getUsername() : String.valueOf(a.getName());
        AuthServerEvents.signIn("success", id, "local");
    }
}
