package com.shashank.unifiedauth.authserver.exchange;

import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;

/** RFC 8693 / RFC 6749 error codes from the spec's exchange error table. Descriptions never contain token values. */
final class ExchangeErrors {
    private ExchangeErrors() { }

    static OAuth2AuthenticationException invalidRequest(String why) { return of(OAuth2ErrorCodes.INVALID_REQUEST, why); }
    static OAuth2AuthenticationException invalidScope(String why) { return of(OAuth2ErrorCodes.INVALID_SCOPE, why); }
    static OAuth2AuthenticationException invalidTarget(String why) { return of("invalid_target", why); }
    static OAuth2AuthenticationException unauthorizedClient(String why) { return of(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT, why); }

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(ExchangeErrors.class);

    private static OAuth2AuthenticationException of(String code, String why) {
        log.info("Token request refused: {} ({})", code, why);      // the description names the rule, never a value
        return new OAuth2AuthenticationException(new OAuth2Error(code, why, null));
    }
}
