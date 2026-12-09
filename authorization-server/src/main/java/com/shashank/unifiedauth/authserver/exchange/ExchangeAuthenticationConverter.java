package com.shashank.unifiedauth.authserver.exchange;

import com.shashank.unifiedauth.authserver.config.ListenerGuard;
import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationToken;
import org.springframework.security.web.authentication.AuthenticationConverter;

/**
 * Parses an RFC 8693 token-exchange request (T054). Replaces the built-in converter. Refused before any lookup: any request that
 * did not arrive on the private listener, more or fewer than one {@code audience}, {@code resource}, {@code actor_token}, an unsupported
 * subject token type or requested token type. The subject token type for PATs is the project's own URN (spike 2).
 */
public class ExchangeAuthenticationConverter implements AuthenticationConverter {

    public static final String ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
    public static final String PAT_TOKEN_TYPE = "urn:uagp:params:oauth:token-type:pat";

    private final ListenerGuard listeners;
    private final boolean patSupported;

    public ExchangeAuthenticationConverter(ListenerGuard listeners, boolean patSupported) {
        this.listeners = listeners;
        this.patSupported = patSupported;
    }

    @Override
    public Authentication convert(HttpServletRequest request) {
        if (!AuthorizationGrantType.TOKEN_EXCHANGE.getValue().equals(request.getParameter("grant_type"))) return null;
        if (!listeners.isPrivate(request)) throw ExchangeErrors.unauthorizedClient("Token exchange is not available on this listener");
        String subjectToken = single(request, "subject_token");
        String subjectType = single(request, "subject_token_type");
        if (!ACCESS_TOKEN_TYPE.equals(subjectType) && !(patSupported && PAT_TOKEN_TYPE.equals(subjectType))) throw ExchangeErrors.invalidRequest("Unsupported subject_token_type");
        for (String forbidden : new String[] {"actor_token", "actor_token_type", "resource"}) {
            if (request.getParameter(forbidden) != null) throw ExchangeErrors.invalidRequest("Parameter " + forbidden + " is not supported");
        }
        String requestedType = request.getParameter("requested_token_type");
        if (requestedType != null && !ACCESS_TOKEN_TYPE.equals(requestedType)) throw ExchangeErrors.invalidRequest("Unsupported requested_token_type");
        String[] audiences = request.getParameterValues("audience");
        if (audiences == null || audiences.length != 1 || audiences[0].isBlank()) throw ExchangeErrors.invalidRequest("Exactly one audience is required");
        Set<String> scopes = new LinkedHashSet<>();
        String scope = request.getParameter("scope");
        if (scope != null && !scope.isBlank()) scopes.addAll(java.util.Arrays.asList(scope.trim().split("\\s+")));
        Authentication client = SecurityContextHolder.getContext().getAuthentication();
        if (client == null || !client.isAuthenticated()) throw new org.springframework.security.oauth2.core.OAuth2AuthenticationException(org.springframework.security.oauth2.core.OAuth2ErrorCodes.INVALID_CLIENT);
        return new OAuth2TokenExchangeAuthenticationToken(ACCESS_TOKEN_TYPE, subjectToken, subjectType, client, null, null, Set.of(), Set.of(audiences[0]), scopes, Map.of());
    }

    private static String single(HttpServletRequest request, String name) {
        String[] v = request.getParameterValues(name);
        if (v == null || v.length != 1 || v[0].isBlank()) throw ExchangeErrors.invalidRequest("Exactly one " + name + " is required");
        return v[0];
    }
}
