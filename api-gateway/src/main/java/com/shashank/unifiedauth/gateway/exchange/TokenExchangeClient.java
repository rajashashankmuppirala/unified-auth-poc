package com.shashank.unifiedauth.gateway.exchange;

import com.shashank.unifiedauth.gateway.error.GatewayProblems.UpstreamFailure;
import com.shashank.unifiedauth.gateway.principal.GatewayAuthentication;
import com.shashank.unifiedauth.gateway.route.RouteProperties;
import java.time.Duration;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.endpoint.RestClientTokenExchangeTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.TokenExchangeGrantRequest;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.RestClient;

/**
 * RFC 8693 exchange with the Authorization Server's PRIVATE listener (T077, FR-023, ADR-0004). Uses the framework's token-exchange client, authenticates
 * with the Gateway certificate (tls_client_auth), 2 s connect / 5 s read, no retries. A fresh grant request is built per call: no stored authorized
 * client is ever reused, so one caller's token can never be handed to another. Caller-supplied audience or scope cannot reach this code: both come
 * from the route table.
 */
@Component
@org.springframework.context.annotation.Profile("!test")
public class TokenExchangeClient implements TokenExchanger {

    private static final Logger log = LoggerFactory.getLogger(TokenExchangeClient.class);
    private final RestClient restClient;
    private final ClientRegistration registration;

    public TokenExchangeClient(ExchangeProperties props, SslBundles bundles) {
        this.restClient = RestClient.builder()
                .requestFactory(ClientHttpRequestFactoryBuilder.detect().build(HttpClientSettings.ofSslBundle(bundles.getBundle(props.sslBundle())).withTimeouts(Duration.ofSeconds(2), Duration.ofSeconds(5))))
                .configureMessageConverters(c -> c.addCustomConverter(new FormHttpMessageConverter()).addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
                .defaultStatusHandler(new OAuth2ErrorResponseErrorHandler()).build();
        this.registration = ClientRegistration.withRegistrationId("api-gateway").clientId(props.clientId()).clientAuthenticationMethod(ClientAuthenticationMethod.TLS_CLIENT_AUTH)
                .authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE).tokenUri(props.tokenUri()).build();
    }

    @Override
    public Result exchange(GatewayAuthentication auth, RouteProperties.Route route) {
        RestClientTokenExchangeTokenResponseClient client = new RestClientTokenExchangeTokenResponseClient();
        client.setRestClient(restClient);
        boolean pat = auth.gatewayPrincipal().mechanism() == com.shashank.unifiedauth.gateway.principal.GatewayPrincipal.Mechanism.PAT;
        client.setParametersConverter(request -> {      // the complete parameter set is ours: audience and scope come from the route table, never from the caller
            var p = new LinkedMultiValueMap<String, String>();
            p.add("grant_type", AuthorizationGrantType.TOKEN_EXCHANGE.getValue());
            p.add("client_id", registration.getClientId());
            p.add("subject_token", (String) auth.getCredentials());
            p.add("subject_token_type", pat ? "urn:uagp:params:oauth:token-type:pat" : "urn:ietf:params:oauth:token-type:access_token");
            p.add("audience", route.audience());
            p.add("scope", String.join(" ", route.exchangeScopes()));
            return p;
        });
        client.addHeadersConverter(request -> {         // the correlation id travels with the exchange so it appears in the Authorization Server's log (FR-049)
            var h = new org.springframework.http.HttpHeaders();
            String id = org.slf4j.MDC.get("requestId");
            if (id != null) h.set("X-Request-ID", id);
            return h;
        });
        Instant now = Instant.now();
        // the Authorization Server judges the real expiry; these two values only satisfy the framework's constructor
        var subject = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, (String) auth.getCredentials(), now.minusSeconds(1), now.plusSeconds(60));
        try {
            OAuth2AccessTokenResponse response = client.getTokenResponse(new TokenExchangeGrantRequest(registration, subject, null));
            return new Result(response.getAccessToken().getTokenValue(), route.audience());
        } catch (OAuth2AuthorizationException e) {
            String code = e.getError().getErrorCode();
            log.info("Exchange refused: {} ({})", code, describe(e));
            throw switch (code) {
                case "invalid_request" -> new UpstreamFailure(401, "The credential is not acceptable.");
                case "invalid_scope", "invalid_target" -> new UpstreamFailure(403, "Access is denied.");
                default -> new UpstreamFailure(503, "The authorization service is unavailable.");      // invalid_client, unauthorized_client: a configuration fault, logged
            };
        } catch (RuntimeException e) {
            log.warn("Exchange could not be performed: {}", describe(e));
            throw new UpstreamFailure(503, "The authorization service is unavailable.");
        }
    }

    /** class and message of the most specific cause, shortened; never a request or response body */
    public static String describe(Throwable t) {
        Throwable c = t;
        while (c.getCause() != null && c.getCause() != c) c = c.getCause();
        String m = String.valueOf(c.getMessage()).replaceAll("[\\r\\n]", " ");
        return c.getClass().getSimpleName() + ": " + (m.length() > 160 ? m.substring(0, 160) : m);
    }
}
