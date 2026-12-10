package com.shashank.unifiedauth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.restclient.autoconfigure.RestTemplateAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

/**
 * Regression test for review finding IR-02 (SEC-011, ADR-0016). A service that defines its own {@code JwtDecoder} bean used to replace the starter's decoder and with it the
 * issuer, audience, type, classification and caller validators. The guarantee is that the validators apply to WHATEVER decoder the service ends up with, including one that does no
 * validation at all. A decoder in the authorization-server role is a different decoder (user info, external tokens) and must be left alone.
 */
class ServiceDefinedDecoderTest {

    static final RSAKey KEY;
    static { try { KEY = new RSAKeyGenerator(2048).keyID("k").generate(); } catch (Exception e) { throw new ExceptionInInitializerError(e); } }

    @TempDir Path dir;

    @Configuration @EnableWebSecurity static class Web { }

    /** the careless case: signature checked, nothing else */
    @Configuration
    static class SignatureOnlyDecoder {
        @Bean JwtDecoder jwtDecoder() throws Exception {
            NimbusJwtDecoder d = NimbusJwtDecoder.withPublicKey(KEY.toRSAPublicKey()).signatureAlgorithm(org.springframework.security.oauth2.jose.jws.SignatureAlgorithm.RS256).validateType(false).build();
            d.setJwtValidator(t -> org.springframework.security.oauth2.core.OAuth2TokenValidatorResult.success());      // the signature is all this decoder checks
            return d;
        }
    }

    /** the worse case: a decoder that is not a Nimbus decoder and verifies nothing */
    @Configuration
    static class TrustingDecoder {
        @Bean JwtDecoder jwtDecoder() {
            return token -> {
                try {
                    JWTClaimsSet c = SignedJWT.parse(token).getJWTClaimsSet();
                    return Jwt.withTokenValue(token).header("alg", "RS256").header("typ", "at+jwt").claims(m -> m.putAll(c.getClaims())).issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
                } catch (Exception e) { throw new JwtException("unparseable", e); }
            };
        }
    }

    WebApplicationContextRunner runner(String role, Class<?> decoderConfig) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12"); ks.load(null, null);
        Path file = dir.resolve("trust.p12");
        try (OutputStream out = Files.newOutputStream(file)) { ks.store(out, "changeit".toCharArray()); }
        return new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(SslAutoConfiguration.class, RestTemplateAutoConfiguration.class,
                        org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration.class, PlatformSecurityAutoConfiguration.class))
                .withUserConfiguration(Web.class, decoderConfig)
                .withPropertyValues("spring.ssl.bundle.jks.keyserver.truststore.location=file:" + file, "spring.ssl.bundle.jks.keyserver.truststore.password=changeit",
                        "spring.ssl.bundle.jks.keyserver.truststore.type=PKCS12", "platform.security.role=" + role, "platform.security.ssl-bundle=keyserver",
                        "platform.security.issuer-uri=https://auth.uagp.test:8443", "platform.security.jwk-set-uri=https://auth.uagp.test:8443/oauth2/jwks", "platform.security.audience=service-a",
                        "platform.security.allowed-callers[0]=api-gateway", "platform.security.own-scopes[0]=project:read", "platform.security.workloads.api-gateway=CN=api-gateway,OU=workload,O=uagp");
    }

    static String token(Consumer<JWTClaimsSet.Builder> tweak) throws Exception {
        JWTClaimsSet.Builder b = new JWTClaimsSet.Builder().issuer("https://auth.uagp.test:8443").subject("usr_1").audience("service-a").jwtID(UUID.randomUUID().toString())
                .issueTime(new Date()).notBeforeTime(new Date()).expirationTime(new Date(System.currentTimeMillis() + 60_000))
                .claim("token_use", "internal").claim("client_id", "api-gateway").claim("scope", List.of("project:read")).claim("principal_type", "user")
                .claim("origin_client_id", "spa-app-a").claim("source_type", "oauth").claim("auth_method", "interactive").claim("act", Map.of("sub", "api-gateway"));
        tweak.accept(b);
        SignedJWT j = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k").type(new JOSEObjectType("at+jwt")).build(), b.build());
        j.sign(new RSASSASigner(KEY));
        return j.serialize();
    }

    @Test
    void aServiceDefinedSignatureOnlyDecoderStillGetsEveryValidator() throws Exception {
        runner("service", SignatureOnlyDecoder.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            JwtDecoder effective = ctx.getBean(JwtDecoder.class);
                        assertThatThrownBy(() -> effective.decode(token(b -> b.audience("service-b")))).as("wrong audience").isInstanceOf(JwtException.class);
            assertThatThrownBy(() -> effective.decode(token(b -> b.issuer("https://evil.example")))).as("wrong issuer").isInstanceOf(JwtException.class);
            assertThatThrownBy(() -> effective.decode(token(b -> b.claim("token_use", "external")))).as("external token").isInstanceOf(JwtException.class);
            assertThatThrownBy(() -> effective.decode(token(b -> b.claim("client_id", "service-b")))).as("caller not allowed").isInstanceOf(JwtException.class);
            assertThatThrownBy(() -> effective.decode(token(b -> b.expirationTime(new Date(System.currentTimeMillis() - 120_000))))).as("expired").isInstanceOf(JwtException.class);
        });
    }

    @Test
    void aDecoderThatVerifiesNothingAtAllStillGetsEveryValidator() throws Exception {
        runner("service", TrustingDecoder.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            JwtDecoder effective = ctx.getBean(JwtDecoder.class);
            assertThatThrownBy(() -> effective.decode(token(b -> b.audience("service-z")))).isInstanceOf(JwtException.class);
            assertThatThrownBy(() -> effective.decode(token(b -> b.issuer("https://evil.example")))).isInstanceOf(JwtException.class);
            assertThatThrownBy(() -> effective.decode(token(b -> b.claim("token_use", "external")))).isInstanceOf(JwtException.class);
        });
    }

    @Test
    void positiveControl_aCorrectInternalTokenIsStillAccepted() throws Exception {
        runner("service", SignatureOnlyDecoder.class).run(ctx -> {
            Jwt jwt = ctx.getBean(JwtDecoder.class).decode(token(b -> { }));
            assertThat(jwt.getSubject()).isEqualTo("usr_1");
            assertThat(jwt.getAudience()).containsExactly("service-a");
        });
    }

    @Test
    void theAuthorizationServerRoleOwnsItsOwnDecoderAndItIsNotWrapped() throws Exception {
        runner("authorization-server", SignatureOnlyDecoder.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            JwtDecoder effective = ctx.getBean(JwtDecoder.class);
            // its own (signature-only) decoder, untouched: a token for another audience still decodes, because this decoder is not the service chain's
            assertThat(effective.decode(token(b -> b.audience("service-b"))).getAudience()).containsExactly("service-b");
        });
    }
}
