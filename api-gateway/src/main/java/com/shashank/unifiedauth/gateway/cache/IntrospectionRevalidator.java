package com.shashank.unifiedauth.gateway.cache;

import com.shashank.unifiedauth.gateway.error.GatewayProblems;
import com.shashank.unifiedauth.gateway.exchange.ExchangeProperties;
import com.shashank.unifiedauth.gateway.metrics.ExchangeMetrics;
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
import org.springframework.http.MediaType;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.RestClient;

/**
 * Revalidation over the Authorization Server's private introspection endpoint (T167). A PAT was introspected moments ago, while the request was being authenticated, so its answer is
 * used as is; an OAuth access token is introspected now. The answer carries the CURRENT effective scopes and roles (the server re-applies today's role permissions), never a cached value.
 * Unreachable, slow or malformed answers are 503: the credential could not be judged.
 */
public class IntrospectionRevalidator implements SourceRevalidator {

    private static final Logger log = LoggerFactory.getLogger(IntrospectionRevalidator.class);
    private final RestClient client;
    private final ExchangeProperties props;
    private final ExchangeMetrics metrics;

    public IntrospectionRevalidator(ExchangeProperties props, SslBundles bundles, ExchangeMetrics metrics) {
        this.props = props;
        this.metrics = metrics;
        this.client = RestClient.builder().requestFactory(ClientHttpRequestFactoryBuilder.detect()
                .build(HttpClientSettings.ofSslBundle(bundles.getBundle(props.sslBundle())).withTimeouts(Duration.ofSeconds(2), Duration.ofSeconds(5)))).build();
    }

    @Override
    @SuppressWarnings("unchecked")
    public Current revalidate(GatewayAuthentication authentication) {
        GatewayPrincipal p = authentication.gatewayPrincipal();
        if (p.mechanism() == GatewayPrincipal.Mechanism.PAT) return new Current(p.scopes(), p.roles());          // introspected during authentication of this very request
        long start = System.nanoTime();
        Map<String, Object> body;
        try {
            var form = new LinkedMultiValueMap<String, String>();
            form.add("token", (String) authentication.getCredentials());
            form.add("client_id", props.clientId());
            body = client.post().uri(props.introspectionUri()).contentType(MediaType.APPLICATION_FORM_URLENCODED).body(form).retrieve().body(Map.class);
        } catch (RuntimeException e) {
            metrics.introspection("unavailable", Duration.ofNanos(System.nanoTime() - start));
            log.warn("Source revalidation could not be performed: {}", com.shashank.unifiedauth.gateway.exchange.TokenExchangeClient.describe(e));
            throw new GatewayProblems.UpstreamFailure(503, "The authorization service is unavailable.");
        }
        Duration took = Duration.ofNanos(System.nanoTime() - start);
        if (body == null) { metrics.introspection("unavailable", took); throw new GatewayProblems.UpstreamFailure(503, "The authorization service is unavailable."); }
        if (!Boolean.TRUE.equals(body.get("active"))) { metrics.introspection("inactive", took); throw new GatewayProblems.UpstreamFailure(401, "The credential is not acceptable."); }
        metrics.introspection("active", took);
        String scope = String.valueOf(body.getOrDefault("scope", ""));
        Set<String> scopes = scope.isBlank() ? Set.of() : Set.copyOf(Arrays.asList(scope.split(" ")));
        List<String> roles = body.get("roles") instanceof List<?> l ? l.stream().map(String::valueOf).toList() : List.of();
        return new Current(scopes, roles);
    }
}
