package com.shashank.unifiedauth.security;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

/** Test-owned key set: real RS256 signatures over real claim sets, one defect at a time. */
final class TestKeys {

    static final String ISSUER = "https://auth.uagp.test:8443";
    final RSAKey key;
    final PlatformSecurityProperties props;

    TestKeys() throws Exception {
        key = new RSAKeyGenerator(2048).keyID("test-key").generate();
        props = new PlatformSecurityProperties(PlatformSecurityProperties.Role.SERVICE, "bundle", ISSUER, "https://auth.uagp.test:8443/oauth2/jwks", "service-a",
                List.of("api-gateway"), false, java.time.Duration.ofSeconds(30), List.of("project:read", "project:write"), Map.of("api-gateway", "CN=api-gateway,OU=workload,O=uagp"));
    }

    JwtDecoder decoder() throws Exception {
        NimbusJwtDecoder d = NimbusJwtDecoder.withPublicKey(key.toRSAPublicKey()).signatureAlgorithm(org.springframework.security.oauth2.jose.jws.SignatureAlgorithm.RS256).validateType(false).build();
        d.setJwtValidator(InternalTokenValidators.forService(props));
        return d;
    }

    /** a token that passes every validator */
    JWTClaimsSet.Builder good() {
        Instant now = Instant.now();
        return new JWTClaimsSet.Builder().issuer(ISSUER).subject("usr_00000000-0000-0000-0000-000000000001").audience("service-a").issueTime(Date.from(now)).notBeforeTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(120))).jwtID(UUID.randomUUID().toString()).claim("client_id", "api-gateway").claim("scope", List.of("project:read", "report:read"))
                .claim("token_use", "internal").claim("principal_type", "user").claim("origin_client_id", "spa-app-a").claim("source_type", "oauth").claim("source_ref", "auth-1")
                .claim("auth_method", "interactive").claim("roles", List.of("USER")).claim("act", Map.of("sub", "api-gateway"));
    }

    String sign(JWTClaimsSet claims) throws Exception { return sign(claims, "at+jwt"); }

    String sign(JWTClaimsSet claims, String typ) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("test-key").type(typ == null ? null : new JOSEObjectType(typ)).build(), claims);
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    /** HS256 using the PUBLIC key bytes as the secret: the classic algorithm-confusion attack */
    String confused(JWTClaimsSet claims) throws Exception {
        byte[] secret = key.toRSAPublicKey().getEncoded();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).type(new JOSEObjectType("at+jwt")).build(), claims);
        jwt.sign(new MACSigner(java.util.Arrays.copyOf(secret.length >= 32 ? secret : new byte[32], Math.max(32, secret.length))));
        return jwt.serialize();
    }

    String unsigned(JWTClaimsSet claims) { return new PlainJWT(claims).serialize(); }
}
