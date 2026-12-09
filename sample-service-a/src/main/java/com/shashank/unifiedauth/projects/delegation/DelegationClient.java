package com.shashank.unifiedauth.projects.delegation;

import com.shashank.unifiedauth.projects.error.DelegationErrorHandler;
import com.shashank.unifiedauth.security.PlatformAuthenticationToken;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Configuration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

/**
 * Service A acting for someone else (T137, T138, FR-037, FR-038, FR-060). It authenticates to the Authorization Server's private listener with its own
 * certificate (tls_client_auth, client id {@code service-a}), exchanges the token it RECEIVED for one addressed to Service B, and calls Service B with the
 * NEW token over mutual TLS. The incoming token is used only as the exchange's subject and never appears in the call to Service B. Scopes are named here,
 * explicitly, per operation; the Authorization Server independently refuses anything the user, the route or the policy does not allow.
 */
@Component
@EnableConfigurationProperties(DelegationProperties.class)
public class DelegationClient {

    private static final Logger log = LoggerFactory.getLogger(DelegationClient.class);
    static final String ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
    static final String TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";

    private final java.util.function.Supplier<RestClient> restSupplier;
    private final DelegationProperties props;

    /** the HTTP client (and with it the workload key store) is built on first use: the application starts, and its own tests run, without outbound identity */
    public DelegationClient(DelegationProperties props, SslBundles bundles) {
        this.props = props;
        this.restSupplier = new java.util.function.Supplier<>() {
            private volatile RestClient built;
            @Override public RestClient get() {
                RestClient r = built;
                if (r == null) {
                    synchronized (this) {
                        if (built == null) built = RestClient.builder().requestFactory(ClientHttpRequestFactoryBuilder.detect()
                                .build(HttpClientSettings.ofSslBundle(bundles.getBundle(props.sslBundle())).withTimeouts(props.connectTimeout(), props.readTimeout()))).build();
                        r = built;
                    }
                }
                return r;
            }
        };
    }

    private RestClient rest() { return restSupplier.get(); }

    /** the internal token this request arrived with (validated by the starter); used ONLY as the exchange's subject */
    public static String incomingToken() {
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        if (a instanceof PlatformAuthenticationToken t) return t.getToken().getTokenValue();
        throw new IllegalStateException("No validated incoming token on this request");
    }

    /** RFC 8693: the user's token for Service B, subject preserved, Service A as actor, only the scopes named here */
    public String delegatedToken(String scope) {
        var form = new LinkedMultiValueMap<String, String>();
        form.add("grant_type", TOKEN_EXCHANGE);
        form.add("client_id", props.clientId());
        form.add("subject_token", incomingToken());
        form.add("subject_token_type", ACCESS_TOKEN_TYPE);
        form.add("audience", "service-b");
        form.add("scope", scope);
        String who = com.shashank.unifiedauth.security.CurrentPrincipal.find().map(com.shashank.unifiedauth.security.PlatformPrincipal::id).orElse("-");
        try {
            String token = tokenRequest(form, "delegation");
            com.shashank.unifiedauth.projects.audit.ServiceAEvents.delegatedCall("issued", who, "service-b");
            return token;
        } catch (RuntimeException e) {
            com.shashank.unifiedauth.projects.audit.ServiceAEvents.delegatedCall(e instanceof com.shashank.unifiedauth.projects.ProblemException p && p.status().is4xxClientError() ? "refused" : "unavailable", who, "service-b");
            throw e;
        }
    }

    /** OAuth2 client credentials: a machine token for Service B with no user in it (T140, FR-039) */
    public String machineToken(String scope) {
        var form = new LinkedMultiValueMap<String, String>();
        form.add("grant_type", "client_credentials");
        form.add("client_id", props.clientId());
        form.add("scope", scope);
        try {
            String token = tokenRequest(form, "machine");
            com.shashank.unifiedauth.projects.audit.ServiceAEvents.machineCall("issued", "service-b");
            return token;
        } catch (RuntimeException e) {
            com.shashank.unifiedauth.projects.audit.ServiceAEvents.machineCall(e instanceof com.shashank.unifiedauth.projects.ProblemException p && p.status().is4xxClientError() ? "refused" : "unavailable", "service-b");
            throw e;
        }
    }

    private String tokenRequest(LinkedMultiValueMap<String, String> form, String what) {
        try {
            Map<String, Object> body = rest().post().uri(props.tokenUri()).contentType(MediaType.APPLICATION_FORM_URLENCODED).headers(this::correlation).body(form)
                    .retrieve().body(new ParameterizedTypeReference<Map<String, Object>>() { });
            Object token = body == null ? null : body.get("access_token");
            if (!(token instanceof String s) || s.isBlank()) throw DelegationErrorHandler.unavailable();
            return s;
        } catch (RestClientResponseException e) {
            log.info("event=service.token.refused kind={} status={}", what, e.getStatusCode().value());     // status only: never the body, never a token
            throw DelegationErrorHandler.exchangeStatus(e.getStatusCode().value());
        } catch (ResourceAccessException e) {
            log.warn("event=service.token.unavailable kind={} cause={}", what, e.getMostSpecificCause().getClass().getSimpleName());
            throw DelegationErrorHandler.exchangeFailure(e);
        }
    }

    /** a call to Service B with a freshly issued token; failures are mapped by {@link DelegationErrorHandler} */
    public <T> T callServiceB(String token, HttpMethod method, String path, Object body, ParameterizedTypeReference<T> type) {
        try {
            var spec = rest().method(method).uri(props.serviceBUri() + path).headers(h -> { h.setBearerAuth(token); correlation(h); });
            if (body != null) spec = spec.contentType(MediaType.APPLICATION_JSON).body(body);
            T result = spec.retrieve().body(type);
            com.shashank.unifiedauth.projects.audit.ServiceAEvents.serviceCall("success", com.shashank.unifiedauth.security.CurrentPrincipal.find().map(com.shashank.unifiedauth.security.PlatformPrincipal::id).orElse("-"), "service-b", 200);
            return result;
        } catch (RestClientResponseException e) {
            com.shashank.unifiedauth.projects.audit.ServiceAEvents.serviceCall("refused", com.shashank.unifiedauth.security.CurrentPrincipal.find().map(com.shashank.unifiedauth.security.PlatformPrincipal::id).orElse("-"), "service-b", e.getStatusCode().value());
            log.info("event=service.call.refused target=service-b status={}", e.getStatusCode().value());
            throw DelegationErrorHandler.targetStatus(e.getStatusCode().value());
        } catch (ResourceAccessException e) {
            log.warn("event=service.call.failed target=service-b cause={}", e.getMostSpecificCause().getClass().getSimpleName());
            throw DelegationErrorHandler.targetFailure(e);
        }
    }

    private void correlation(org.springframework.http.HttpHeaders h) {
        String id = MDC.get("requestId");
        if (id != null) h.set("X-Request-ID", id);
    }
}
