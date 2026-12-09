package com.shashank.unifiedauth.authserver.clients;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.web.authentication.AuthenticationConverter;

/**
 * RFC 7009 section 2.1 lets a public client revoke a token it holds by presenting only its client_id. The framework's
 * public-client authentication applies solely to code redemption with a PKCE verifier, so a browser app could not
 * revoke its own token on logout. This converter recognises exactly that request (T043, FR-044, ADR-0010).
 */
public class PublicClientRevocationConverter implements AuthenticationConverter {

    static final String MARKER = "uagp.public.revocation";
    private final String revocationPath;

    public PublicClientRevocationConverter(String revocationPath) {
        this.revocationPath = revocationPath;
    }

    @Override
    public Authentication convert(HttpServletRequest request) {
        if (!"POST".equals(request.getMethod()) || !request.getRequestURI().equals(request.getContextPath() + revocationPath)) return null;
        if (request.getHeader(HttpHeaders.AUTHORIZATION) != null) return null;                       // another mechanism is in use
        String clientId = request.getParameter("client_id");
        if (clientId == null || clientId.isBlank()) return null;
        if (request.getParameter("client_secret") != null || request.getParameter("client_assertion") != null
                || request.getParameter("client_assertion_type") != null || request.getParameter("code_verifier") != null) return null;
        return new OAuth2ClientAuthenticationToken(clientId, ClientAuthenticationMethod.NONE, null, Map.of(MARKER, Boolean.TRUE));
    }
}
