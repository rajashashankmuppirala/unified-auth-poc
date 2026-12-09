package com.shashank.unifiedauth.gateway.security.bff;

import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** JSON answers of the session namespace. Never a redirect and never a Bearer challenge: these routes are called by scripts and by the page, not navigated to. */
final class BffProblems {
    private BffProblems() { }

    static void write(HttpServletResponse res, int status, String detail) throws IOException {
        res.setStatus(status);
        res.setContentType("application/problem+json");
        res.setHeader("Cache-Control", "no-store");
        String title = switch (status) { case 401 -> "Unauthorized"; case 403 -> "Forbidden"; default -> "Error"; };
        res.getOutputStream().write(("{\"type\":\"about:blank\",\"title\":\"" + title + "\",\"status\":" + status + ",\"detail\":\"" + detail.replace("\"", "'") + "\"}").getBytes(StandardCharsets.UTF_8));
    }
}
