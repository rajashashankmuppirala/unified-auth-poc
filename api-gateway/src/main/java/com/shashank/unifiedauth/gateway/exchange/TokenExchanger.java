package com.shashank.unifiedauth.gateway.exchange;

import com.shashank.unifiedauth.gateway.principal.GatewayAuthentication;
import com.shashank.unifiedauth.gateway.route.RouteProperties;

/** Obtains the internal token for one request. No result is cached (the token cache is disabled until Phase 8). */
public interface TokenExchanger {

    record Result(String token, String audience) { }

    /** @throws com.shashank.unifiedauth.gateway.error.GatewayProblems.UpstreamFailure mapped per the exchange error table */
    Result exchange(GatewayAuthentication authentication, RouteProperties.Route route);
}
