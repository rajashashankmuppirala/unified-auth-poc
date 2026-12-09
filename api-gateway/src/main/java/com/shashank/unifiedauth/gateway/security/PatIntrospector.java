package com.shashank.unifiedauth.gateway.security;

import com.shashank.unifiedauth.gateway.error.GatewayProblems;
import com.shashank.unifiedauth.gateway.exchange.ExchangeProperties;
import com.shashank.unifiedauth.gateway.principal.GatewayAuthentication;
import com.shashank.unifiedauth.gateway.principal.GatewayPrincipal;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Profile;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.RestClient;

/**
 * PAT authentication (T107, FR-015, FR-016, ADR-0005): a {@code pat_}-prefixed value is introspected on the Authorization Server's PRIVATE endpoint with the
 * Gateway certificate. Inactive means 401 and there is no fallback to another mechanism. If introspection cannot be performed the credential was not judged,
 * so the answer is 503. The raw PAT stays in the authentication's credentials for the exchange step only and is never forwarded.
 */
@Component
@Profile("!test")
public class PatIntrospector implements PatAuthenticator {

    private static final Logger log = LoggerFactory.getLogger(PatIntrospector.class);
    private final RestClient client;
    private final ExchangeProperties props;

    public PatIntrospector(ExchangeProperties props, SslBundles bundles) {
        this.props = props;
        this.client = RestClient.builder().requestFactory(ClientHttpRequestFactoryBuilder.detect()
                .build(HttpClientSettings.ofSslBundle(bundles.getBundle(props.sslBundle())).withTimeouts(Duration.ofSeconds(2), Duration.ofSeconds(5)))).build();
    }

    @Override
    @SuppressWarnings("unchecked")
    public GatewayAuthentication authenticate(String token) {
        Map<String, Object> body;
        try {
            var form = new LinkedMultiValueMap<String, String>();
            form.add("token", token);
            form.add("client_id", props.clientId());
            body = client.post().uri(props.introspectionUri()).contentType(MediaType.APPLICATION_FORM_URLENCODED).body(form).retrieve().body(Map.class);
        } catch (RuntimeException e) {
            log.warn("PAT introspection could not be performed: {}", com.shashank.unifiedauth.gateway.exchange.TokenExchangeClient.describe(e));
            throw new GatewayProblems.AuthenticationUnavailable("introspection unavailable");
        }
        if (body == null || !Boolean.TRUE.equals(body.get("active"))) throw new BadCredentialsException("inactive credential");     // the same answer for unknown, expired, revoked and disabled owner
        String scope = String.valueOf(body.getOrDefault("scope", ""));
        Set<String> scopes = scope.isBlank() ? Set.of() : Set.copyOf(Arrays.asList(scope.split(" ")));
        List<String> roles = body.get("roles") instanceof List<?> l ? l.stream().map(String::valueOf).toList() : List.of();
        var principal = new GatewayPrincipal(String.valueOf(body.get("sub")), GatewayPrincipal.Type.USER, "pat", GatewayPrincipal.Mechanism.PAT, String.valueOf(body.get("pat_id")), scopes, roles, "pat", null);
        return new GatewayAuthentication(principal, token, scopes.stream().map(s -> new SimpleGrantedAuthority("SCOPE_" + s)).toList());
    }
}
