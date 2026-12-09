package com.shashank.unifiedauth.gateway.metrics;

import com.shashank.unifiedauth.gateway.error.GatewayProblems;
import com.shashank.unifiedauth.gateway.exchange.TokenExchanger;
import com.shashank.unifiedauth.gateway.principal.GatewayAuthentication;
import com.shashank.unifiedauth.gateway.route.RouteProperties;
import java.time.Duration;

/** Times every REAL exchange at the Authorization Server (T171). It sits innermost, directly around the HTTP client, so cache hits are (correctly) not counted as exchanges. */
public final class MeteredTokenExchanger implements TokenExchanger {

    private final TokenExchanger delegate;
    private final ExchangeMetrics metrics;

    public MeteredTokenExchanger(TokenExchanger delegate, ExchangeMetrics metrics) {
        this.delegate = delegate;
        this.metrics = metrics;
    }

    @Override
    public Result exchange(GatewayAuthentication authentication, RouteProperties.Route route) {
        long start = System.nanoTime();
        try {
            Result r = delegate.exchange(authentication, route);
            metrics.exchange("issued", Duration.ofNanos(System.nanoTime() - start));
            return r;
        } catch (GatewayProblems.UpstreamFailure e) {
            metrics.exchange(e.status() >= 500 ? "unavailable" : "refused", Duration.ofNanos(System.nanoTime() - start));
            throw e;
        }
    }
}
