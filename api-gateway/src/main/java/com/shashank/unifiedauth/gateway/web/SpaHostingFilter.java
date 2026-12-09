package com.shashank.unifiedauth.gateway.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Serves each Angular application from its own host name (T122, FR-051): {@code app-a.uagp.localhost} and {@code app-b.uagp.localhost} are separate origins, so
 * their storage, tokens and client registrations are separate. A path without a file extension is a client-side route and receives {@code index.html}
 * (SPA fallback); a missing file with an extension is a plain 404. Responses carry a strict Content-Security-Policy: scripts and styles from this origin
 * only, no inline script, and the only third-party origin the page may talk to is the Authorization Server.
 */
public class SpaHostingFilter extends OncePerRequestFilter {

    static final Map<String, String> DIRECT_APPS = Map.of("app-a.uagp.localhost", "app-a", "app-b.uagp.localhost", "app-b");
    static final String BFF_HOST = "bff.uagp.localhost";
    static final String BFF_APP = "app-a-bff";

    private final Path root;
    private final String csp;
    private final Map<String, String> appByHost;

    public SpaHostingFilter(Path root, String authority) { this(root, authority, false); }

    /** the BFF host's application is served ONLY when BFF mode is enabled: with it off, nothing of the mode exists */
    public SpaHostingFilter(Path root, String authority, boolean bffEnabled) {
        var apps = new java.util.HashMap<>(DIRECT_APPS);
        if (bffEnabled) apps.put(BFF_HOST, BFF_APP);
        this.appByHost = Map.copyOf(apps);
        this.root = root.toAbsolutePath().normalize();
        this.csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' " + authority
                + "; form-action 'self' " + authority + "; base-uri 'self'; object-src 'none'; frame-ancestors 'none'";
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws ServletException, IOException {
        String app = appByHost.get(hostOf(request));
        String path = request.getRequestURI();
        boolean read = "GET".equals(request.getMethod()) || "HEAD".equals(request.getMethod());
        if (app == null || !read || path.equals("/api") || path.startsWith("/api/")) {
            chain.doFilter(request, response);
            return;
        }
        Path base = root.resolve(app).resolve("browser").normalize();
        Path file = path.equals("/") ? base.resolve("index.html") : base.resolve(path.substring(1)).normalize();
        boolean inside = file.startsWith(base);
        boolean hasExtension = path.substring(path.lastIndexOf('/') + 1).contains(".");
        if (inside && Files.isRegularFile(file)) {
            send(response, file, !file.getFileName().toString().equals("index.html"), request.getMethod());
        } else if (inside && !hasExtension && Files.isRegularFile(base.resolve("index.html"))) {
            send(response, base.resolve("index.html"), false, request.getMethod());     // client-side route
        } else {
            response.sendError(404);
        }
    }

    private void send(HttpServletResponse response, Path file, boolean immutable, String method) throws IOException {
        String name = file.getFileName().toString();
        response.setContentType(contentType(name));
        response.setHeader("Content-Security-Policy", csp);
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        response.setHeader("Cross-Origin-Opener-Policy", "same-origin");
        response.setHeader("Cache-Control", immutable && name.matches(".*-[A-Z0-9]{8}\\.(js|css)") ? "public, max-age=31536000, immutable" : "no-cache");
        response.setContentLengthLong(Files.size(file));
        if (!"HEAD".equals(method)) Files.copy(file, response.getOutputStream());
    }

    static String hostOf(HttpServletRequest request) {
        String host = request.getServerName();
        return host == null ? "" : host.toLowerCase(Locale.ROOT);
    }

    static String contentType(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        if (n.endsWith(".html")) return "text/html;charset=UTF-8";
        if (n.endsWith(".js") || n.endsWith(".mjs")) return "text/javascript;charset=UTF-8";
        if (n.endsWith(".css")) return "text/css;charset=UTF-8";
        if (n.endsWith(".svg")) return "image/svg+xml";
        if (n.endsWith(".ico")) return "image/x-icon";
        if (n.endsWith(".json")) return "application/json";
        if (n.endsWith(".txt")) return "text/plain;charset=UTF-8";
        if (n.endsWith(".png")) return "image/png";
        if (n.endsWith(".woff2")) return "font/woff2";
        return "application/octet-stream";
    }
}
