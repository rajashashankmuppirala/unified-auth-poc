package com.shashank.unifiedauth.projects.audit;

import com.shashank.unifiedauth.security.SecurityEventLogger;

/**
 * Service A's audit events (T169, FR-049): a call made on a person's behalf and an independent machine call, each with its outcome. Same one-line schema as every other component
 * (the shared logger sanitises values and redacts anything credential-shaped). Identifiers only: never a token.
 */
public final class ServiceAEvents {

    private static final SecurityEventLogger LOG = new SecurityEventLogger("service-a");
    public static final java.util.Set<String> TYPES = java.util.Set.of("delegated_call", "machine_call", "service_call");

    private static volatile io.micrometer.core.instrument.MeterRegistry registry;
    private ServiceAEvents() { }

    /** called once by the metrics binder; without a registry (unit tests) counting is simply skipped */
    public static void bind(io.micrometer.core.instrument.MeterRegistry r) { registry = r; }

    /** tags come from the fixed sets below only: never a person, a credential or a token (T171) */
    private static void count(String kind, String outcome) {
        var r = registry;
        if (r == null) return;
        String o = switch (outcome) { case "issued", "success", "refused", "unavailable" -> outcome; default -> "other"; };
        io.micrometer.core.instrument.Counter.builder("uagp.service.calls").description("Service-to-service calls made by Service A").tag("kind", kind).tag("outcome", o).register(r).increment();
    }

    /** Service A asked for a token to act for {@code principal} */
    public static void delegatedCall(String outcome, String principal, String audience) { count("delegated", outcome); LOG.event("delegated_call", outcome, principal, "actor=service-a audience=" + audience); }

    /** Service A asked for a token to act as itself */
    public static void machineCall(String outcome, String audience) { count("machine", outcome); LOG.event("machine_call", outcome, "service-a", "principalType=machine audience=" + audience); }

    /** the call to the target with the new token */
    public static void serviceCall(String outcome, String principal, String target, int status) { count("target", outcome); LOG.event("service_call", outcome, principal, "target=" + target + " status=" + status); }
}
