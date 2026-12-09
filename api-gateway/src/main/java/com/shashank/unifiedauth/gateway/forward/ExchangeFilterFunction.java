package com.shashank.unifiedauth.gateway.forward;

import com.shashank.unifiedauth.gateway.audit.GatewayEvents;
import com.shashank.unifiedauth.gateway.error.GatewayProblems;
import com.shashank.unifiedauth.gateway.exchange.TokenExchanger;
import com.shashank.unifiedauth.gateway.principal.GatewayAuthentication;
import com.shashank.unifiedauth.gateway.route.RouteProperties;
import com.shashank.unifiedauth.security.CorrelationIdFilter;
import java.net.SocketTimeoutException;
import org.springframework.http.HttpHeaders;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.servlet.function.HandlerFilterFunction;
import org.springframework.web.servlet.function.ServerRequest;
import org.springframework.web.servlet.function.ServerResponse;

/**
 * The exchange step of the request pipeline (T078): obtain the internal token, SET (never forward) {@code Authorization}, mark it for the allowlist, add
 * the request id, call the fixed destination, and label the response. If the exchange fails nothing is forwarded. Downstream failures map to 502/504.
 */
public final class ExchangeFilterFunction {
    private ExchangeFilterFunction() { }

    public static HandlerFilterFunction<ServerResponse, ServerResponse> forRoute(RouteProperties.Route route, TokenExchanger exchanger, GatewayEvents events) {
        return (request, next) -> {
            Authentication a = SecurityContextHolder.getContext().getAuthentication();
            if (!(a instanceof GatewayAuthentication auth)) return GatewayProblems.response(401, "Authentication is required.");
            String principal = auth.gatewayPrincipal().id();
            String mechanism = auth.gatewayPrincipal().mechanism().text();
            TokenExchanger.Result result;
            try {
                result = exchanger.exchange(auth, route);
            } catch (GatewayProblems.UpstreamFailure e) {
                events.exchange("refused", mechanism, principal, route.audience(), "status=" + e.status());
                return GatewayProblems.response(e.status(), e.getMessage());
            }
            events.exchange("issued", mechanism, principal, route.audience(), "route=" + route.id());
            String requestId = CorrelationIdFilter.normalize(String.valueOf(request.servletRequest().getAttribute(CorrelationIdFilter.MDC_KEY)));
            String bearer = "Bearer " + result.token();
            ServerRequest forwarded = ServerRequest.from(request).headers(h -> { h.set(HttpHeaders.AUTHORIZATION, bearer); h.set(CorrelationIdFilter.HEADER, requestId); })
                    .attribute(HeaderAllowlist.MARK, bearer).build();
            try {
                ServerResponse response = next.handle(forwarded);
                // the response X-Request-ID is written once, by CorrelationIdFilter, from the same normalized value
                response.headers().set("X-UAGP-Exchange", "aud=" + result.audience() + ";outcome=issued");
                return response;
            } catch (ResourceAccessException e) {
                org.slf4j.LoggerFactory.getLogger(ExchangeFilterFunction.class).warn("Downstream call failed: {} {}", e.getClass().getSimpleName(), e.getMostSpecificCause().getClass().getSimpleName());
                boolean timeout = e.getCause() instanceof SocketTimeoutException || e.getCause() instanceof java.net.http.HttpTimeoutException;
                events.exchange("downstream_failed", mechanism, principal, route.audience(), timeout ? "timeout" : "unreachable");
                return GatewayProblems.response(timeout ? 504 : 502, timeout ? "The service did not answer in time." : "The service could not be reached.");
            } catch (RuntimeException e) {
                org.slf4j.LoggerFactory.getLogger(ExchangeFilterFunction.class).warn("Downstream call failed: {} cause {}", e.getClass().getSimpleName(), e.getCause() == null ? "-" : e.getCause().getClass().getSimpleName());
                if (e.getCause() instanceof java.net.http.HttpTimeoutException || e.getCause() instanceof SocketTimeoutException) return GatewayProblems.response(504, "The service did not answer in time.");
                if (e.getCause() instanceof java.io.IOException) return GatewayProblems.response(502, "The service could not be reached.");
                throw e;
            }
        };
    }
}
