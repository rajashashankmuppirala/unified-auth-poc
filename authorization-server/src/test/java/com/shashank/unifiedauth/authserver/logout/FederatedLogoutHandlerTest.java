package com.shashank.unifiedauth.authserver.logout;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.authserver.identity.FederatedLoginSuccessHandler;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;

/** T123: where the browser goes after the Authorization Server session has ended. */
class FederatedLogoutHandlerTest {

    static final String ISSUER = "https://auth.uagp.localhost:9444";
    static final String UPSTREAM = "https://idp.uagp.test:8444/realms/uagp/protocol/openid-connect/logout";
    static final String APP = "https://app-a.uagp.localhost:9444/";

    private OidcLogoutAuthenticationToken token(String target, String state) {
        return new OidcLogoutAuthenticationToken("hint", UsernamePasswordAuthenticationToken.authenticated("u", null, java.util.List.of()), "sid", "spa-app-a", target, state);
    }

    @Test
    void aLocalSignInGoesStraightToTheRegisteredUriWithState() throws Exception {
        var response = new MockHttpServletResponse();
        new FederatedLogoutHandler(UPSTREAM, ISSUER).onAuthenticationSuccess(new MockHttpServletRequest(), response, token(APP, "abc"));
        assertThat(response.getRedirectedUrl()).isEqualTo(APP + "?state=abc");
    }

    @Test
    void aFederatedSignInEndsTheUpstreamSessionFirstThenReturnsToTheCompletionPoint() throws Exception {
        var handler = new FederatedLogoutHandler(UPSTREAM, ISSUER);
        var request = new MockHttpServletRequest();
        var session = request.getSession(true);
        session.setAttribute(FederatedLoginSuccessHandler.UPSTREAM_ID_TOKEN, "upstream.id.token");
        handler.upstreamHintCapture().convert(request);                  // what the framework's converter chain does before the session ends
        session.invalidate();
        var response = new MockHttpServletResponse();
        handler.onAuthenticationSuccess(request, response, token(APP, "abc"));
        String url = response.getRedirectedUrl();
        assertThat(url).startsWith(UPSTREAM + "?").contains("id_token_hint=upstream.id.token").contains("post_logout_redirect_uri=");
        assertThat(java.net.URLDecoder.decode(url, java.nio.charset.StandardCharsets.UTF_8)).contains(ISSUER + "/logout/complete?next=" + APP + "&state=abc");
    }

    @Test
    void withoutAnUpstreamSessionOrProviderThereIsNoUpstreamRedirect() throws Exception {
        var response = new MockHttpServletResponse();
        new FederatedLogoutHandler("", ISSUER).onAuthenticationSuccess(new MockHttpServletRequest(), response, token(APP, null));
        assertThat(response.getRedirectedUrl()).isEqualTo(APP);
        var noHint = new MockHttpServletResponse();
        new FederatedLogoutHandler(UPSTREAM, ISSUER).onAuthenticationSuccess(new MockHttpServletRequest(), noHint, token(APP, null));
        assertThat(noHint.getRedirectedUrl()).isEqualTo(APP);
    }

    @Test
    void anApplicationThatNamesNoReturnUriGetsTheSignInPage() throws Exception {
        var response = new MockHttpServletResponse();
        new FederatedLogoutHandler("", ISSUER).onAuthenticationSuccess(new MockHttpServletRequest(), response, token(null, null));
        assertThat(response.getRedirectedUrl()).isEqualTo("/login?logout");
    }

    @Test
    void theAuthorizationServerSessionIsEndedEvenIfTheFrameworkLeftItAlive() throws Exception {
        var request = new MockHttpServletRequest();
        var session = (org.springframework.mock.web.MockHttpSession) request.getSession(true);
        new FederatedLogoutHandler("", ISSUER).onAuthenticationSuccess(request, new MockHttpServletResponse(), token(APP, null));
        assertThat(session.isInvalid()).as("central logout must end the central session").isTrue();
    }
}
