package com.shashank.unifiedauth.authserver.config;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Set;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

/**
 * Where an unauthenticated browser goes (T041). Normally the login page; with {@code idp=<registration id>} for a
 * configured upstream provider it goes straight to that provider. The hint can only select among configured providers.
 */
public class LoginEntryPoint implements AuthenticationEntryPoint {

    private final Set<String> federationRegistrations;

    public LoginEntryPoint(Set<String> federationRegistrations) {
        this.federationRegistrations = Set.copyOf(federationRegistrations);
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException ex) throws IOException {
        String idp = request.getParameter("idp");
        String target = idp != null && federationRegistrations.contains(idp) ? "/oauth2/authorization/" + idp : "/login";
        response.sendRedirect(request.getContextPath() + target);
    }
}
