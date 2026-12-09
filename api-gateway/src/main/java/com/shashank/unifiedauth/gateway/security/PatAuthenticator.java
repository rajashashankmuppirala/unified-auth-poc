package com.shashank.unifiedauth.gateway.security;

import com.shashank.unifiedauth.gateway.principal.GatewayAuthentication;

/** Authenticates a {@code pat_}-prefixed credential by asking the Authorization Server (Phase 3). Absent until then: PAT-shaped values are refused. */
public interface PatAuthenticator {
    GatewayAuthentication authenticate(String token);
}
