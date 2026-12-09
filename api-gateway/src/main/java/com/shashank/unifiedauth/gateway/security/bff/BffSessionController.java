package com.shashank.unifiedauth.gateway.security.bff;

import com.shashank.unifiedauth.gateway.audit.GatewayEvents;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;

/**
 * Session status and logout of BFF mode (T159, T161; contracts/gateway-bff-api.yaml). Nothing returned here is an OAuth token: status carries identity, scopes and roles only,
 * logout carries an opaque one-time link. The paths exist only when the BFF is enabled.
 */
@RestController
@ConditionalOnProperty(prefix = "uagp.bff", name = "enabled", havingValue = "true")
public class BffSessionController {

    private static final Logger log = LoggerFactory.getLogger(BffSessionController.class);
    private final BffProperties props;
    private final BffSessionService sessions;
    private final BffLogoutTickets tickets;
    private final JwtDecoder decoder;
    private final RestClient authorizationServer;
    private final GatewayEvents events;

    public BffSessionController(BffProperties props, BffSessionService sessions, BffLogoutTickets tickets, JwtDecoder decoder, RestClient bffAuthorizationServerRestClient, GatewayEvents events) {
        this.props = props;
        this.sessions = sessions;
        this.tickets = tickets;
        this.decoder = decoder;
        this.authorizationServer = bffAuthorizationServerRestClient;
        this.events = events;
    }

    /** these paths belong to the BFF host only (FR-042: distinct host names); on any other host they do not exist */
    private void requireBffHost(HttpServletRequest request) {
        if (!props.host().equalsIgnoreCase(request.getServerName())) throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.NOT_FOUND);
    }

    @GetMapping(path = "/bff/session", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> status(Authentication auth, HttpServletRequest request, HttpServletResponse response) {
        requireBffHost(request);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("authenticated", false);
        out.put("mode", "bff");
        if (auth instanceof OAuth2AuthenticationToken session) {
            try {
                Jwt access = decoder.decode(sessions.accessToken(session, request, response));
                OidcUser user = (OidcUser) session.getPrincipal();
                List<String> scope = access.getClaimAsStringList("scope");
                List<String> roles = access.getClaimAsStringList("roles");
                out.put("authenticated", true);
                out.put("userId", access.getSubject());
                out.put("displayName", user.getFullName() != null ? user.getFullName() : user.getPreferredUsername() != null ? user.getPreferredUsername() : access.getSubject());
                out.put("scopes", scope == null ? List.of() : scope);
                out.put("roles", roles == null ? List.of() : roles);
            } catch (BffSessionService.SessionEnded | org.springframework.security.oauth2.jwt.JwtException e) {
                var s = request.getSession(false);
                if (s != null) s.invalidate();
            }
        }
        return ResponseEntity.ok().header("Cache-Control", "no-store").body(out);
    }

    /** revokes the server-side tokens, ends the session, and returns a one-time link for the central logout (CSRF protected by the chain) */
    @PostMapping(path = "/bff/logout", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> logout(Authentication auth, HttpServletRequest request, HttpServletResponse response) {
        requireBffHost(request);
        String idToken = null;
        if (auth instanceof OAuth2AuthenticationToken session) {
            if (session.getPrincipal() instanceof OidcUser user) idToken = user.getIdToken().getTokenValue();
            sessions.peek(session, request).ifPresent(c -> revoke(c));
            sessions.forget(session, request, response);
            events.session("logout", session.getName(), "mode=bff");
        }
        var s = request.getSession(false);
        if (s != null) s.invalidate();
        Map<String, Object> out = new LinkedHashMap<>();
        if (idToken != null) out.put("centralLogoutUrl", props.publicBase() + "/bff/logout/central?ticket=" + tickets.issue(idToken));
        return ResponseEntity.ok().header("Cache-Control", "no-store").body(out);
    }

    /** the second hop of central logout: the one-time ticket becomes the redirect to the Authorization Server's end-session endpoint */
    @GetMapping("/bff/logout/central")
    public void central(@RequestParam(name = "ticket", required = false) String ticket, HttpServletRequest request, HttpServletResponse response) throws IOException {
        requireBffHost(request);
        var hint = tickets.redeem(ticket);
        if (hint.isEmpty()) { response.sendRedirect("/"); return; }
        response.sendRedirect(props.endSessionUri() + "?id_token_hint=" + URLEncoder.encode(hint.get(), StandardCharsets.UTF_8)
                + "&post_logout_redirect_uri=" + URLEncoder.encode(props.publicBase() + "/", StandardCharsets.UTF_8));
    }

    /** RFC 7009: the refresh token first (it can mint more), then the access token. A failure is logged by status only and never blocks the logout. */
    private void revoke(OAuth2AuthorizedClient client) {
        if (client.getRefreshToken() != null) revokeOne(client.getRefreshToken().getTokenValue(), "refresh_token");
        revokeOne(client.getAccessToken().getTokenValue(), "access_token");
    }

    private void revokeOne(String token, String hint) {
        try {
            var form = new LinkedMultiValueMap<String, String>();
            form.add("token", token);
            form.add("token_type_hint", hint);
            authorizationServer.post().uri(props.revocationUri()).headers(h -> h.setBasicAuth(props.clientId(), props.clientSecret()))
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED).body(form).retrieve().toBodilessEntity();
        } catch (RuntimeException e) {
            log.warn("event=bff.revoke outcome=failed kind={} cause={}", hint, e.getClass().getSimpleName());
        }
    }
}
