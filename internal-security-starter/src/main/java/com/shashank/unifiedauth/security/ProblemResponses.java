package com.shashank.unifiedauth.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;

/** JSON 401 and 403 (T062). Bodies and headers never include a token, a claim value, or the reason a token was rejected. */
public final class ProblemResponses {
    private ProblemResponses() { }

    public static final AuthenticationEntryPoint ENTRY_POINT = (HttpServletRequest req, HttpServletResponse res, AuthenticationException ex) -> {
        res.setHeader("WWW-Authenticate", "Bearer");
        write(res, 401, "Unauthorized", "Authentication is required.");
    };

    public static final AccessDeniedHandler DENIED = (HttpServletRequest req, HttpServletResponse res, AccessDeniedException ex) ->
            write(res, 403, "Forbidden", "Access is denied.");

    static void write(HttpServletResponse res, int status, String title, String detail) throws IOException {
        res.setStatus(status);
        res.setContentType("application/problem+json");
        res.setHeader("Cache-Control", "no-store");
        res.getOutputStream().write(("{\"type\":\"about:blank\",\"title\":\"" + title + "\",\"status\":" + status + ",\"detail\":\"" + detail + "\"}").getBytes(StandardCharsets.UTF_8));
    }
}
