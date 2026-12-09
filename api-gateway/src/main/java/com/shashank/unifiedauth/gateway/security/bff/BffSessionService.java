package com.shashank.unifiedauth.gateway.security.bff;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.ClientAuthorizationException;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;

/**
 * The server-side token holder of BFF mode (T157, T158). Access and refresh tokens live ONLY in the session's authorized-client record; this class hands the
 * current access token to the Gateway's own pipeline (never to the browser) and renews it with the refresh token when it is about to expire. If renewal fails the
 * session is over: nothing is retried, nothing is kept.
 */
public class BffSessionService {

    private static final Logger log = LoggerFactory.getLogger(BffSessionService.class);

    /** the session cannot supply a valid access token any more */
    public static final class SessionEnded extends RuntimeException {
        public SessionEnded(String message) { super(message); }
    }

    private final BffProperties props;
    private final OAuth2AuthorizedClientManager manager;
    private final OAuth2AuthorizedClientRepository clients;

    public BffSessionService(BffProperties props, OAuth2AuthorizedClientManager manager, OAuth2AuthorizedClientRepository clients) {
        this.props = props;
        this.manager = manager;
        this.clients = clients;
    }

    /** the current access token value (renewed if needed); throws {@link SessionEnded} when it cannot be obtained */
    public String accessToken(Authentication principal, HttpServletRequest request, HttpServletResponse response) {
        return authorizedClient(principal, request, response).getAccessToken().getTokenValue();
    }

    public OAuth2AuthorizedClient authorizedClient(Authentication principal, HttpServletRequest request, HttpServletResponse response) {
        OAuth2AuthorizeRequest authorize = OAuth2AuthorizeRequest.withClientRegistrationId(props.registrationId()).principal(principal)
                .attribute(HttpServletRequest.class.getName(), request).attribute(HttpServletResponse.class.getName(), response).build();
        try {
            OAuth2AuthorizedClient client = manager.authorize(authorize);
            if (client == null || client.getAccessToken() == null) throw new SessionEnded("no authorized client in this session");
            return client;
        } catch (ClientAuthorizationException e) {
            log.info("event=bff.refresh outcome=failed error={}", e.getError().getErrorCode());      // the error code only: never a token or a response body
            throw new SessionEnded("the tokens could not be renewed");
        }
    }

    public Optional<OAuth2AuthorizedClient> peek(Authentication principal, HttpServletRequest request) {
        return Optional.ofNullable(clients.loadAuthorizedClient(props.registrationId(), principal, request));
    }

    public void forget(Authentication principal, HttpServletRequest request, HttpServletResponse response) {
        clients.removeAuthorizedClient(props.registrationId(), principal, request, response);
    }
}
