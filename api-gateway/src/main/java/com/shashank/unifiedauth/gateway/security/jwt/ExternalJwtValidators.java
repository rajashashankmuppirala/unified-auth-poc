package com.shashank.unifiedauth.gateway.security.jwt;

import java.time.Duration;
import java.util.List;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.JwtTypeValidator;

/**
 * What an EXTERNAL token must satisfy at the Gateway (T075, token-claims.md): RS256 signature (decoder), {@code typ=at+jwt}, issuer, timestamps with
 * 30 s skew, audience exactly {@code gateway-api}, {@code token_use=external}. Internal tokens, ID tokens and upstream tokens fail on {@code typ},
 * {@code aud} or {@code token_use}. Messages name the check, never a value.
 */
public final class ExternalJwtValidators {

    public static final String AUDIENCE = "gateway-api";
    private ExternalJwtValidators() { }

    public static OAuth2TokenValidator<Jwt> forIssuer(String issuer) {
        return new DelegatingOAuth2TokenValidator<>(new JwtTimestampValidator(Duration.ofSeconds(30)), new JwtIssuerValidator(issuer), new JwtTypeValidator("at+jwt"),
                jwt -> { List<String> aud = jwt.getAudience(); return aud != null && aud.size() == 1 && AUDIENCE.equals(aud.get(0)) ? OAuth2TokenValidatorResult.success() : fail("audience"); },
                jwt -> "external".equals(jwt.getClaimAsString("token_use")) ? OAuth2TokenValidatorResult.success() : fail("token_use"),
                jwt -> jwt.getSubject() != null && jwt.getClaimAsString("principal_type") != null && jwt.getClaimAsString("client_id") != null ? OAuth2TokenValidatorResult.success() : fail("claims"));
    }

    private static OAuth2TokenValidatorResult fail(String check) {
        return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "Token failed validation: " + check, null));
    }
}
