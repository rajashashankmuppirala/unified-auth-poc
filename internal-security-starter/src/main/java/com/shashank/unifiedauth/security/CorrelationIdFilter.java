package com.shashank.unifiedauth.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import java.util.regex.Pattern;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Accepts an {@code X-Request-ID} of {@code [A-Za-z0-9-]{8,64}} and otherwise generates one (T063, FR-049). This filter carries no security decision: it
 * only labels the request for logs, so it deliberately runs outside the security chain and cannot widen access.
 */
public class CorrelationIdFilter extends OncePerRequestFilter {

    public static final String HEADER = "X-Request-ID";
    public static final String MDC_KEY = "requestId";
    private static final Pattern VALID = Pattern.compile("[A-Za-z0-9-]{8,64}");

    public static String normalize(String supplied) {
        return supplied != null && VALID.matcher(supplied).matches() ? supplied : UUID.randomUUID().toString();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        String id = normalize(req.getHeader(HEADER));
        req.setAttribute(MDC_KEY, id);
        MDC.put(MDC_KEY, id);
        res.setHeader(HEADER, id);
        try { chain.doFilter(req, res); }
        finally {
            // one line per request with the correlation id in the log context; the path only, never the query string (it could carry a credential)
            LoggerFactory.getLogger("request").info("{} {} -> {}", req.getMethod(), req.getRequestURI().replaceAll("[\\r\\n]", "_"), res.getStatus());
            MDC.remove(MDC_KEY);
        }
    }
}
