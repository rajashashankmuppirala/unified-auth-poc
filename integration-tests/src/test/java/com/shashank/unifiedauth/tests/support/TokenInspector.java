package com.shashank.unifiedauth.tests.support;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.text.ParseException;

/** Decodes and verifies a token against the published JWKS. It never prints token values: failures name only the check that failed. */
public final class TokenInspector {

    private final SignedJWT jwt;

    private TokenInspector(SignedJWT jwt) { this.jwt = jwt; }

    public static TokenInspector of(String token) {
        try { return new TokenInspector(SignedJWT.parse(token)); } catch (ParseException e) { throw new AssertionError("value is not a signed JWT"); }
    }

    public TokenInspector verifiedWith(JWKSet jwks) {
        try {
            var key = jwks.getKeyByKeyId(jwt.getHeader().getKeyID());
            if (key == null) throw new AssertionError("no published key matches the token's kid");
            if (!jwt.verify(new RSASSAVerifier(key.toRSAKey()))) throw new AssertionError("signature does not verify against the published key");
            return this;
        } catch (com.nimbusds.jose.JOSEException e) { throw new AssertionError("signature check failed: " + e.getClass().getSimpleName()); }
    }

    public String type() { return jwt.getHeader().getType() == null ? null : jwt.getHeader().getType().getType(); }

    public JWTClaimsSet claims() {
        try { return jwt.getJWTClaimsSet(); } catch (ParseException e) { throw new AssertionError("claims are not readable"); }
    }

    @Override public String toString() { return "TokenInspector[redacted]"; }
}
