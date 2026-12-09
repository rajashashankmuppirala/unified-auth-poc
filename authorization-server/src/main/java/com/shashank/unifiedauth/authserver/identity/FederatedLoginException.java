package com.shashank.unifiedauth.authserver.identity;

import org.springframework.security.core.AuthenticationException;

/** A federated sign-in that must be refused. The message is internal; users always see one generic failure. */
public class FederatedLoginException extends AuthenticationException {
    public FederatedLoginException(String message) {
        super(message);
    }
}
