package com.shashank.unifiedauth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.jwk.JWKSet;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.boot.restclient.RestTemplateBuilder;
import org.springframework.security.oauth2.jwt.JwtException;

class JwksRetrievalTest {
    @Test
    void fetchesThePublicKeyAndRejectsASeparateSigner() throws Exception {
        TestKeys trusted = new TestKeys();
        TestKeys untrusted = new TestKeys();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        byte[] jwks = new JWKSet(trusted.key.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
        server.createContext("/jwks", exchange -> {
            try (exchange) {
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, jwks.length);
                exchange.getResponseBody().write(jwks);
            }
        });
        server.start();
        try {
            var props = new PlatformSecurityProperties(PlatformSecurityProperties.Role.SERVICE, TestKeys.ISSUER,
                    "http://127.0.0.1:" + server.getAddress().getPort() + "/jwks", "service-a",
                    List.of("api-gateway"), Duration.ofSeconds(30), List.of("project:read"), null, null);
            var decoder = new PlatformSecurityConfig().platformJwtDecoder(props, new RestTemplateBuilder());
            assertThat(decoder.decode(trusted.sign(trusted.good().build())).getAudience()).containsExactly("service-a");
            assertThatThrownBy(() -> decoder.decode(untrusted.sign(untrusted.good().build()))).isInstanceOf(JwtException.class);
        } finally {
            server.stop(0);
        }
    }
}
