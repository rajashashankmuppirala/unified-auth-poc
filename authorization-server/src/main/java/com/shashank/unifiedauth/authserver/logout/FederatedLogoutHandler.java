package com.shashank.unifiedauth.authserver.logout;

import com.shashank.unifiedauth.authserver.identity.FederatedLoginSuccessHandler;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.net.URI;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Completes an OIDC RP-initiated logout (T123, FR-044, G-06). The framework has already validated {@code id_token_hint}, the registered
 * {@code post_logout_redirect_uri} and the session, and has ended the Authorization Server session. This handler decides where the browser goes next:
 * <ul>
 *   <li>a local sign-in: straight to the application's registered post-logout URI (with {@code state} when one was sent);</li>
 *   <li>a federated sign-in: first to the upstream provider's end-session endpoint (with the upstream ID token as hint) so the upstream session ends too,
 *       which then returns to {@code /logout/complete}, which forwards to the same registered URI.</li>
 * </ul>
 * Nothing here revokes a token: central logout leaves tokens valid until they expire (at most 5 minutes) and leaves personal access tokens alone.
 */
public class FederatedLogoutHandler implements AuthenticationSuccessHandler {

    static final String HINT_ATTRIBUTE = "uagp.logout.upstream-hint";
    private static final Logger log = LoggerFactory.getLogger(FederatedLogoutHandler.class);

    private final String upstreamEndSession;     // empty when no federation is configured
    private final String completeUri;            // this server's /logout/complete, an allowed post-logout URI at the upstream provider

    public FederatedLogoutHandler(String upstreamEndSession, String issuer) {
        this.upstreamEndSession = upstreamEndSession == null ? "" : upstreamEndSession;
        this.completeUri = issuer + "/logout/complete";
    }

    /** a converter that only records the upstream hint (it returns null so the framework's own converter still runs); the session is gone after logout */
    public AuthenticationConverter upstreamHintCapture() {
        return request -> {
            HttpSession session = request.getSession(false);
            Object hint = session == null ? null : session.getAttribute(FederatedLoginSuccessHandler.UPSTREAM_ID_TOKEN);
            if (hint instanceof String s) request.setAttribute(HINT_ATTRIBUTE, s);
            return null;
        };
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication) throws IOException {
        // The framework has validated id_token_hint and the post-logout URI. Make certain the Authorization Server session is really over (this is the
        // central session every application relies on); it is a no-op when the framework already ended it.
        new SecurityContextLogoutHandler().logout(request, response, null);
        String target = null;
        String state = null;
        if (authentication instanceof OidcLogoutAuthenticationToken token) {
            target = token.getPostLogoutRedirectUri();
            state = token.getState();
        }
        Object hint = request.getAttribute(HINT_ATTRIBUTE);
        if (hint instanceof String upstreamIdToken && !upstreamEndSession.isBlank()) {
            UriComponentsBuilder next = UriComponentsBuilder.fromUriString(completeUri);
            if (target != null) next.queryParam("next", target);
            if (state != null) next.queryParam("state", state);
            String url = UriComponentsBuilder.fromUriString(upstreamEndSession).queryParam("id_token_hint", upstreamIdToken)
                    .queryParam("post_logout_redirect_uri", next.build().encode().toUriString()).build().encode().toUriString();
            log.info("event=logout.central federated=true");
            response.sendRedirect(url);
            return;
        }
        log.info("event=logout.central federated=false");
        response.sendRedirect(finalTarget(target, state));
    }

    /** the registered post-logout URI plus state, or the sign-in page when the application named none */
    public static String finalTarget(String target, String state) {
        if (target == null || target.isBlank()) return "/login?logout";
        UriComponentsBuilder b = UriComponentsBuilder.fromUri(URI.create(target));
        if (state != null) b.queryParam("state", state);
        return b.build().encode().toUriString();
    }
}
