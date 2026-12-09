package com.shashank.unifiedauth.authserver.config;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;

/**
 * Every sign-in failure looks the same: wrong password, unknown login, disabled user, refused federation. The real cause is
 * visible only in logs (T035: "wrong password and disabled user fail with the same message").
 */
public class UniformFailureHandler extends SimpleUrlAuthenticationFailureHandler {
    public UniformFailureHandler() {
        super("/login?error");
    }

    @Override
    public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response, AuthenticationException exception) throws IOException, jakarta.servlet.ServletException {
        logger.info("Sign-in refused: " + exception.getClass().getSimpleName());
        com.shashank.unifiedauth.authserver.audit.AuthServerEvents.signIn("failure", "-", request.getRequestURI().contains("oauth2") ? "federated" : "local");
        super.onAuthenticationFailure(request, response, new BadCredentialsException("Bad credentials"));
    }
}
