package com.shashank.unifiedauth.projects;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.shashank.unifiedauth.security.InternalTokenValidators;
import com.shashank.unifiedauth.security.PlatformSecurityProperties;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

/** Real-signature test tokens for service tests. The service's own validators and caller check run unchanged. */
final class TestSupport {

    static final String ISSUER = "https://auth.uagp.localhost:9444";
    static final String ALICE = "usr_00000000-0000-0000-0000-000000000001";
    static final String BOB = "usr_00000000-0000-0000-0000-000000000002";
    static final String CAROL = "usr_00000000-0000-0000-0000-000000000004";
    static final RSAKey KEY;
    static {
        try {
            KEY = new RSAKeyGenerator(2048).keyID("test").generate();
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private TestSupport() { }

    @TestConfiguration
    static class Keys {
        @Bean
        JwtDecoder jwtDecoder(PlatformSecurityProperties props) throws Exception {
            NimbusJwtDecoder d = NimbusJwtDecoder.withPublicKey(KEY.toRSAPublicKey()).signatureAlgorithm(SignatureAlgorithm.RS256).validateType(false).build();
            d.setJwtValidator(InternalTokenValidators.forService(props));      // the service's real validators
            return d;
        }
    }

    static JWTClaimsSet.Builder claims(String audience, String subject, boolean machine, List<String> scopes, List<String> roles) {
        Instant now = Instant.now();
        JWTClaimsSet.Builder b = new JWTClaimsSet.Builder().issuer(ISSUER).subject(subject).audience(audience).issueTime(Date.from(now)).notBeforeTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(120))).jwtID(UUID.randomUUID().toString()).claim("client_id", "api-gateway").claim("scope", scopes).claim("token_use", "internal")
                .claim("principal_type", machine ? "machine" : "user").claim("origin_client_id", machine ? subject : "spa-app-a").claim("source_type", "oauth").claim("source_ref", "auth-1")
                .claim("auth_method", machine ? "client_credentials" : "interactive").claim("act", Map.of("sub", "api-gateway"));
        if (!machine) b.claim("roles", roles);
        return b;
    }

    static String sign(JWTClaimsSet claims) throws Exception { return sign(claims, "at+jwt"); }

    static String sign(JWTClaimsSet claims, String typ) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("test").type(typ == null ? null : new JOSEObjectType(typ)).build(), claims);
        jwt.sign(new RSASSASigner(KEY));
        return jwt.serialize();
    }

    static String user(String id, List<String> scopes, String... roles) throws Exception { return sign(claims("service-a", id, false, scopes, List.of(roles)).build()); }
    static String machine(List<String> scopes) throws Exception { return sign(claims("service-a", "external-automation-client", true, scopes, List.of()).build()); }
}
