package com.shashank.unifiedauth.security;

import java.util.Collection;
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
 * The validators every internal token must pass (T060, token-claims.md §What each validator requires). Each fails closed and independently:
 * issuer, timestamps with the configured skew, header type {@code at+jwt}, exactly one audience equal to this service, {@code token_use=internal},
 * an allowed {@code client_id}, and required claims.
 * Signature and the RS256-only rule are enforced by the decoder itself.
 */
public final class InternalTokenValidators {

    private InternalTokenValidators() { }

    public static OAuth2TokenValidator<Jwt> forService(PlatformSecurityProperties p) {
        return new DelegatingOAuth2TokenValidator<>(
                new JwtTimestampValidator(p.clockSkew()),
                new JwtIssuerValidator(p.issuerUri()),
                new JwtTypeValidator("at+jwt"),
                audience(p.audience()),
                claimEquals("token_use", "internal"),
                allowedCaller(p.allowedCallers()),
                requiredClaims("sub", "scope", "client_id", "principal_type", "origin_client_id", "source_type", "auth_method", "jti"));
    }

    static OAuth2TokenValidator<Jwt> audience(String expected) {
        return jwt -> {
            List<String> aud = jwt.getAudience();
            return aud != null && aud.size() == 1 && aud.get(0).equals(expected) ? OAuth2TokenValidatorResult.success() : failure("audience");
        };
    }

    static OAuth2TokenValidator<Jwt> claimEquals(String name, String expected) {
        return jwt -> expected.equals(jwt.getClaimAsString(name)) ? OAuth2TokenValidatorResult.success() : failure(name);
    }

    static OAuth2TokenValidator<Jwt> allowedCaller(Collection<String> allowed) {
        return jwt -> {
            String client = jwt.getClaimAsString("client_id");
            return client != null && allowed.contains(client) ? OAuth2TokenValidatorResult.success() : failure("client_id");
        };
    }

    static OAuth2TokenValidator<Jwt> requiredClaims(String... names) {
        return jwt -> {
            for (String n : names) if (jwt.getClaim(n) == null) return failure("claim_" + n);
            return OAuth2TokenValidatorResult.success();
        };
    }

    /** the description names only the failed check, never a claim value */
    static OAuth2TokenValidatorResult failure(String check) {
        return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "Token failed validation: " + check, null));
    }
}
