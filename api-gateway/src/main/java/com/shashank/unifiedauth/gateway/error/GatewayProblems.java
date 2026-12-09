package com.shashank.unifiedauth.gateway.error;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.web.servlet.function.ServerResponse;
import org.springframework.http.MediaType;

/**
 * Consistent problem+json for every failure the Gateway itself produces (T079, FR-060, SEC-005): 400, 401 with the RFC 6750 challenge, 403, 404,
 * 502, 503, 504. No redirects, no HTML, no stack traces, never a credential or a reason that reveals whether a PAT or user exists.
 */
public final class GatewayProblems {
    private GatewayProblems() { }

    /** thrown inside the exchange step; becomes the response without forwarding anything */
    public static class UpstreamFailure extends RuntimeException {
        private final int status;
        public UpstreamFailure(int status, String message) { super(message); this.status = status; }
        public int status() { return status; }
    }

    /** the authentication service (key set or introspection) could not be asked: the credential was not judged, so 503 and not 401 */
    public static class AuthenticationUnavailable extends AuthenticationException {
        public AuthenticationUnavailable(String message) { super(message); }
    }

    static String body(int status, String title, String detail) {
        return "{\"type\":\"about:blank\",\"title\":\"" + title + "\",\"status\":" + status + ",\"detail\":\"" + detail + "\"}";
    }

    public static ServerResponse response(int status, String detail) {
        return ServerResponse.status(status).contentType(MediaType.APPLICATION_PROBLEM_JSON).header("Cache-Control", "no-store").body(body(status, title(status), detail));
    }

    static String title(int status) {
        return switch (status) { case 400 -> "Bad Request"; case 401 -> "Unauthorized"; case 403 -> "Forbidden"; case 404 -> "Not Found"; case 502 -> "Bad Gateway";
            case 503 -> "Service Unavailable"; case 504 -> "Gateway Timeout"; default -> "Error"; };
    }

    static void write(HttpServletResponse res, int status, String detail) throws IOException {
        res.setStatus(status);
        res.setContentType("application/problem+json");
        res.setHeader("Cache-Control", "no-store");
        res.getOutputStream().write(body(status, title(status), detail).getBytes(StandardCharsets.UTF_8));
    }

    /** 401 with a Bearer challenge; 400 for a malformed request; 503 when authentication could not be performed */
    public static final AuthenticationEntryPoint ENTRY_POINT = (HttpServletRequest req, HttpServletResponse res, AuthenticationException ex) -> {
        if (ex instanceof AuthenticationUnavailable) { res.setHeader("Retry-After", "5"); write(res, 503, "Authentication is temporarily unavailable."); return; }
        if (ex instanceof org.springframework.security.oauth2.core.OAuth2AuthenticationException b && "invalid_request".equals(b.getError().getErrorCode())) {
            res.setHeader("WWW-Authenticate", "Bearer error=\"invalid_request\""); write(res, 400, "The request is malformed."); return;
        }
        boolean hadCredential = req.getHeader("Authorization") != null;
        res.setHeader("WWW-Authenticate", hadCredential ? "Bearer error=\"invalid_token\"" : "Bearer");
        write(res, 401, "Authentication is required.");
    };

    public static final AccessDeniedHandler DENIED = (HttpServletRequest req, HttpServletResponse res, org.springframework.security.access.AccessDeniedException ex) -> {
        Object reason = req.getAttribute(com.shashank.unifiedauth.gateway.security.RouteAuthorizationManager.REASON_ATTRIBUTE);
        if ("insufficient_scope".equals(reason)) res.setHeader("WWW-Authenticate", "Bearer error=\"insufficient_scope\"");
        write(res, 403, "Access is denied.");
    };

    public static final AccessDeniedHandler NOT_FOUND = (req, res, ex) -> write(res, 404, "No such resource.");
}
