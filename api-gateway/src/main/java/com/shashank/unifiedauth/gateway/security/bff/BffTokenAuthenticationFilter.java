package com.shashank.unifiedauth.gateway.security.bff;

import com.shashank.unifiedauth.gateway.error.GatewayProblems;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Session to pipeline (T160, FR-043): for {@code /ui-api/**} the server-side access token of the signed-in session is validated by the SAME authentication manager the
 * bearer routes use, and the request continues as {@code /api/**} so route authorization, header allow-lists, the exchange and the proxy are the one set of code for both modes.
 * The resulting authentication is set for THIS request only and is never stored in the session. A caller-supplied Authorization header is ignored (the allow-list strips it).
 */
public class BffTokenAuthenticationFilter extends OncePerRequestFilter {

    static final String UI_PREFIX = "/ui-api/";

    private final BffSessionService sessions;
    private final BffSessionPolicy policy;
    private final AuthenticationManager bearerAuthenticationManager;

    public BffTokenAuthenticationFilter(BffSessionService sessions, BffSessionPolicy policy, AuthenticationManager bearerAuthenticationManager) {
        this.sessions = sessions;
        this.policy = policy;
        this.bearerAuthenticationManager = bearerAuthenticationManager;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) { return !request.getRequestURI().startsWith(request.getContextPath() + UI_PREFIX); }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws ServletException, IOException {
        Authentication session = SecurityContextHolder.getContext().getAuthentication();
        HttpServletRequest forward = new MirrorRequest(request);
        if (!(session instanceof OAuth2AuthenticationToken)) { chain.doFilter(forward, response); return; }       // anonymous: the authorization step answers 401
        try {
            if (request.getSession(false) != null && policy.absoluteLimitReached(request.getSession(false))) throw new BffSessionService.SessionEnded("absolute limit");
            String token = sessions.accessToken(session, request, response);
            Authentication gateway = bearerAuthenticationManager.authenticate(new BearerTokenAuthenticationToken(token));
            SecurityContext context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(gateway);                      // this request only: nothing is saved back to the session
            SecurityContextHolder.setContext(context);
        } catch (BffSessionService.SessionEnded e) {
            endSession(request, response);
            BffProblems.write(response, 401, "The session has ended. Sign in again.");
            return;
        } catch (GatewayProblems.AuthenticationUnavailable e) {
            response.setHeader("Retry-After", "5");
            BffProblems.write(response, 503, "Authentication is temporarily unavailable.");
            return;
        } catch (AuthenticationException e) {
            endSession(request, response);                           // the server-side token was rejected: the session cannot continue
            BffProblems.write(response, 401, "The session has ended. Sign in again.");
            return;
        }
        chain.doFilter(forward, response);
    }

    private void endSession(HttpServletRequest request, HttpServletResponse response) {
        var s = request.getSession(false);
        if (s != null) s.invalidate();
        SecurityContextHolder.clearContext();
    }

    /** presents {@code /ui-api/x} as {@code /api/x} to everything downstream of this filter */
    static final class MirrorRequest extends HttpServletRequestWrapper {
        private final String uri;
        MirrorRequest(HttpServletRequest request) {
            super(request);
            this.uri = request.getContextPath() + "/api/" + request.getRequestURI().substring((request.getContextPath() + UI_PREFIX).length());
        }
        @Override public String getRequestURI() { return uri; }
        @Override public StringBuffer getRequestURL() {
            StringBuffer u = super.getRequestURL();
            int i = u.indexOf(UI_PREFIX);
            return i < 0 ? u : new StringBuffer(u.substring(0, i)).append("/api/").append(u.substring(i + UI_PREFIX.length()));
        }
        @Override public String getServletPath() { return getRequestURI().substring(getContextPath().length()); }
        @Override public String getPathInfo() { return null; }
    }
}
