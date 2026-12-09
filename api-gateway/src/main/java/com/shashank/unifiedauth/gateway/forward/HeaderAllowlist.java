package com.shashank.unifiedauth.gateway.forward;

import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import org.springframework.cloud.gateway.server.mvc.filter.HttpHeadersFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;

/**
 * The header allowlists of contracts/gateway-headers.md (T078, FR-066, AC-082). Anything not listed is dropped. The service-bound {@code Authorization} is
 * kept ONLY when the exchange step marked it (spike 3), so a forgotten or misordered exchange can never forward the caller's own credential.
 */
@Configuration
public class HeaderAllowlist {

    public static final String MARK = "uagp.internal.authorization";
    static final Set<String> REQUEST = Set.of("accept", "accept-language", "content-type", "if-match", "if-none-match", "if-modified-since", "user-agent", "x-request-id", "content-length");
    static final Set<String> RESPONSE = Set.of("content-type", "content-language", "cache-control", "etag", "last-modified", "retry-after", "vary", "content-length");

    @Bean
    HttpHeadersFilter.RequestHttpHeadersFilter requestHeaderAllowlist() {
        return (in, req) -> {
            HttpHeaders out = new HttpHeaders();
            in.forEach((k, v) -> { if (REQUEST.contains(k.toLowerCase(Locale.ROOT))) out.addAll(k, v); });
            String auth = in.getFirst(HttpHeaders.AUTHORIZATION);
            Optional<Object> marked = req.attribute(MARK);
            if (auth != null && marked.isPresent() && marked.get().equals(auth)) out.set(HttpHeaders.AUTHORIZATION, auth);
            return out;
        };
    }

    @Bean
    HttpHeadersFilter.ResponseHttpHeadersFilter responseHeaderAllowlist() {
        return (in, resp) -> {
            HttpHeaders out = new HttpHeaders();
            in.forEach((k, v) -> { if (RESPONSE.contains(k.toLowerCase(Locale.ROOT))) out.addAll(k, v); });
            String location = in.getFirst(HttpHeaders.LOCATION);
            if (location != null && location.startsWith("/") && !location.startsWith("//")) out.set(HttpHeaders.LOCATION, location);      // path only
            return out;
        };
    }
}
