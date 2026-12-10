package com.shashank.unifiedauth.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import com.shashank.unifiedauth.gateway.exchange.TokenExchanger;
import com.shashank.unifiedauth.gateway.security.jwt.ExternalJwtValidators;
import java.net.ServerSocket;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/** T079: a service that cannot be reached is a 502 problem+json with no internal detail. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(GatewayUnreachableTest.Stubs.class)
class GatewayUnreachableTest {

    static int closedPort() throws Exception { try (ServerSocket s = new ServerSocket(0)) { return s.getLocalPort(); } }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws Exception {
        int port = closedPort();
        r.add("uagp.destinations.service-a", () -> "http://127.0.0.1:" + port + "/service-a");
    }

    @TestConfiguration
    static class Stubs {
        @Bean JwtDecoder jwtDecoder() throws Exception {
            NimbusJwtDecoder d = NimbusJwtDecoder.withPublicKey(GatewayFlowTest.KEY.toRSAPublicKey()).signatureAlgorithm(SignatureAlgorithm.RS256).validateType(false).build();
            d.setJwtValidator(ExternalJwtValidators.forIssuer("https://auth.uagp.localhost:9444"));
            return d;
        }
        @Bean TokenExchanger exchanger() { return (a, r) -> new TokenExchanger.Result("INTERNAL", r.audience()); }
    }

    @Autowired MockMvc mvc;

    @Test
    void anUnreachableServiceIsA502WithNoInternalDetail() throws Exception {
        var r = mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + GatewayFlowTest.user("project:read"))).andReturn();
        assertThat(r.getResponse().getStatus()).isIn(502, 504);
        assertThat(r.getResponse().getContentType()).contains("problem+json");
        assertThat(r.getResponse().getContentAsString()).doesNotContain("Exception").doesNotContain("127.0.0.1").doesNotContain("INTERNAL");
    }
}
