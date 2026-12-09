package com.shashank.unifiedauth.gateway.metrics;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import java.time.Duration;
import org.springframework.stereotype.Component;

/**
 * Development metrics (T171, FR-050). Every tag value comes from a small fixed set (outcome, result, reason): no user, credential, audience-per-user or token identifier is ever a tag,
 * so the metrics can be exposed without revealing anything about people.
 */
@Component
public class ExchangeMetrics {

    private final MeterRegistry registry;

    public ExchangeMetrics(MeterRegistry registry) { this.registry = registry; }

    /** an actual call to the Authorization Server's token endpoint */
    public void exchange(String outcome, Duration took) { Timer.builder("uagp.gateway.exchange").description("Token exchanges performed at the Authorization Server").tag("outcome", outcome).register(registry).record(took); }

    /** source revalidation (introspection) before a cache lookup */
    public void introspection(String outcome, Duration took) { Timer.builder("uagp.gateway.introspection").description("Source credential revalidation").tag("outcome", outcome).register(registry).record(took); }

    public void cache(String result) { Counter.builder("uagp.gateway.token.cache").description("Internal token cache lookups").tag("result", result).register(registry).increment(); }

    public void denial(String reason) { Counter.builder("uagp.gateway.denials").description("Requests refused by route authorization").tag("reason", sanitize(reason)).register(registry).increment(); }

    private static String sanitize(String reason) {
        return switch (reason) { case "unauthenticated", "no_route", "mechanism", "principal_type", "insufficient_scope" -> reason; default -> "other"; };
    }
}
