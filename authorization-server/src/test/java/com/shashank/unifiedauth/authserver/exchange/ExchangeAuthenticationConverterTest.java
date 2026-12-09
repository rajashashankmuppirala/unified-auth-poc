package com.shashank.unifiedauth.authserver.exchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.authserver.config.ListenerGuard;
import com.shashank.unifiedauth.authserver.config.ListenerProperties;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationToken;

/** T054: every parameter rule, positive and negative, and the private-listener requirement. */
class ExchangeAuthenticationConverterTest {

    static final String GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
    static final String AT = ExchangeAuthenticationConverter.ACCESS_TOKEN_TYPE;
    final ListenerGuard guard = new ListenerGuard(new ListenerProperties(9443, false, null, null, null, "auth-private", "auth.uagp.internal", null));
    final ExchangeAuthenticationConverter converter = new ExchangeAuthenticationConverter(guard, true);

    @org.junit.jupiter.api.BeforeEach
    void authenticatedClient() {
        var c = org.springframework.security.oauth2.server.authorization.client.RegisteredClient.withId("g").clientId("api-gateway").clientAuthenticationMethod(org.springframework.security.oauth2.core.ClientAuthenticationMethod.TLS_CLIENT_AUTH)
                .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.TOKEN_EXCHANGE).build();
        org.springframework.security.core.context.SecurityContextHolder.getContext().setAuthentication(
                new org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken(c, org.springframework.security.oauth2.core.ClientAuthenticationMethod.TLS_CLIENT_AUTH, null));
    }

    @org.junit.jupiter.api.AfterEach
    void clear() { org.springframework.security.core.context.SecurityContextHolder.clearContext(); }

    @Test
    void anUnauthenticatedClientFailsClosedWithInvalidClient() {
        org.springframework.security.core.context.SecurityContextHolder.clearContext();
        assertThat(refusal(request(9443))).isEqualTo("invalid_client");
    }

    MockHttpServletRequest request(int port) {
        MockHttpServletRequest r = new MockHttpServletRequest("POST", "/oauth2/token");
        r.setLocalPort(port);
        r.setParameter("grant_type", GRANT); r.setParameter("subject_token", "tok"); r.setParameter("subject_token_type", AT);
        r.setParameter("audience", "service-a"); r.setParameter("scope", "project:read report:read");
        return r;
    }

    private String refusal(MockHttpServletRequest r) {
        return ((OAuth2AuthenticationException) assertThatThrownBy(() -> converter.convert(r)).isInstanceOf(OAuth2AuthenticationException.class).actual()).getError().getErrorCode();
    }

    @Test
    void aWellFormedRequestOnThePrivateListenerIsParsed() {
        var t = (OAuth2TokenExchangeAuthenticationToken) converter.convert(request(9443));
        assertThat(t.getSubjectToken()).isEqualTo("tok");
        assertThat(t.getAudiences()).containsExactly("service-a");
        assertThat(t.getScopes()).containsExactlyInAnyOrder("project:read", "report:read");
    }

    @Test
    void otherGrantsAreLeftToTheirOwnConverters() {
        MockHttpServletRequest r = request(9443); r.setParameter("grant_type", "client_credentials");
        assertThat(converter.convert(r)).isNull();
    }

    @Test
    void thePublicListenerIsRefusedBeforeAnythingElseIsLooked() {
        MockHttpServletRequest r = request(9000); r.removeParameter("subject_token");        // also malformed: the listener check must come first
        assertThat(refusal(r)).isEqualTo("unauthorized_client");
    }

    @Test
    void malformedRequestsGetInvalidRequest() {
        for (String drop : new String[] {"subject_token", "subject_token_type", "audience"}) {
            MockHttpServletRequest r = request(9443); r.removeParameter(drop);
            assertThat(refusal(r)).as("missing " + drop).isEqualTo("invalid_request");
        }
        MockHttpServletRequest two = request(9443); two.setParameter("audience", "service-a", "service-b");
        assertThat(refusal(two)).as("two audiences").isEqualTo("invalid_request");
        MockHttpServletRequest twoTokens = request(9443); twoTokens.setParameter("subject_token", "a", "b");
        assertThat(refusal(twoTokens)).as("two subject tokens").isEqualTo("invalid_request");
        for (String forbidden : new String[] {"resource", "actor_token", "actor_token_type"}) {
            MockHttpServletRequest r = request(9443); r.setParameter(forbidden, "x");
            assertThat(refusal(r)).as(forbidden).isEqualTo("invalid_request");
        }
        MockHttpServletRequest badType = request(9443); badType.setParameter("subject_token_type", "urn:ietf:params:oauth:token-type:jwt");
        assertThat(refusal(badType)).isEqualTo("invalid_request");
        MockHttpServletRequest badRequested = request(9443); badRequested.setParameter("requested_token_type", "urn:ietf:params:oauth:token-type:refresh_token");
        assertThat(refusal(badRequested)).isEqualTo("invalid_request");
    }

    @Test
    void thePatTypeIsAcceptedOnlyWhenPatSupportExists() {
        MockHttpServletRequest r = request(9443); r.setParameter("subject_token_type", ExchangeAuthenticationConverter.PAT_TOKEN_TYPE);
        assertThat(converter.convert(r)).isNotNull();
        assertThatThrownBy(() -> new ExchangeAuthenticationConverter(guard, false).convert(r)).isInstanceOf(OAuth2AuthenticationException.class);
    }
}
