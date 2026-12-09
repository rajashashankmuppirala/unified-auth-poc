package com.shashank.unifiedauth.gateway.cache;

import com.shashank.unifiedauth.gateway.principal.GatewayAuthentication;
import java.util.List;
import java.util.Set;

/**
 * Confirms, on EVERY request that could use the cache (hit or miss), that the source credential is still active, and returns what it is allowed to do NOW (FR-047). Results are
 * never cached. If this cannot be done the request fails (503) and the cache is not consulted: the Gateway never serves a token it could not confirm the source for.
 */
public interface SourceRevalidator {

    record Current(Set<String> scopes, List<String> roles) { }

    /** @throws com.shashank.unifiedauth.gateway.error.GatewayProblems.UpstreamFailure 401 when the source is no longer active, 503 when that could not be established */
    Current revalidate(GatewayAuthentication authentication);
}
