package com.shashank.unifiedauth.gateway.audit;

import com.shashank.unifiedauth.security.SecurityEventLogger;
import org.springframework.stereotype.Component;

/** Security events of the Gateway (T081): authentication, route authorization, exchange outcome. Request id, mechanism, principal, audience, outcome; no secrets. */
@Component
public class GatewayEvents {

    private final SecurityEventLogger logger = new SecurityEventLogger("api-gateway");
    private final com.shashank.unifiedauth.gateway.metrics.ExchangeMetrics metrics;

    public GatewayEvents(org.springframework.beans.factory.ObjectProvider<com.shashank.unifiedauth.gateway.metrics.ExchangeMetrics> metrics) { this.metrics = metrics.getIfAvailable(); }

    public void authentication(String outcome, String mechanism, String principal) { logger.event("authentication", outcome, principal, "mechanism=" + mechanism); }
    public void routeAuthorization(String outcome, String routeId, String principal, String reason) { if ("denied".equals(outcome) && metrics != null) metrics.denial(reason); logger.event("route_authorization", outcome, principal, "route=" + routeId + " reason=" + reason); }
    public void cache(String outcome, String mechanism, String principal, String audience) { logger.event("token_cache", outcome, principal, "mechanism=" + mechanism + " audience=" + audience); }
    public void session(String outcome, String principal, String detail) { logger.event("session", outcome, principal, detail); }
    public void exchange(String outcome, String mechanism, String principal, String audience, String detail) { logger.event("exchange", outcome, principal, "mechanism=" + mechanism + " audience=" + audience + " " + detail); }
}
