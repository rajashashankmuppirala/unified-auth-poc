package com.shashank.unifiedauth.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import com.shashank.unifiedauth.gateway.exchange.TokenExchanger;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/** T079: a key set that cannot be fetched is a 503 (the credential was not judged), never a 401, and nothing is forwarded. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(GatewayAvailabilityTest.Down.class)
class GatewayAvailabilityTest {

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        int port = GatewayFlowTest.UPSTREAM.getAddress().getPort();
        r.add("uagp.destinations.service-a", () -> "http://127.0.0.1:" + port + "/service-a");
        r.add("uagp.destinations.service-b", () -> "http://127.0.0.1:" + port + "/service-b");
        r.add("uagp.destinations.identity-api", () -> "http://127.0.0.1:" + port);
    }

    @TestConfiguration
    static class Down {
        @Bean JwtDecoder jwtDecoder() { return token -> { throw new JwtException("Couldn't retrieve remote JWK set: connection refused"); }; }
        @Bean TokenExchanger exchanger() { return (a, r) -> new TokenExchanger.Result("INTERNAL", r.audience()); }
    }

    @Autowired MockMvc mvc;

    @Test
    void anUnreachableKeySetIsA503WithRetryAfterAndNothingIsForwarded() throws Exception {
        GatewayFlowTest.SEEN.set(null);
        var r = mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + GatewayFlowTest.user("project:read"))).andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(503);
        assertThat(r.getResponse().getHeader("Retry-After")).isNotNull();
        assertThat(r.getResponse().getContentType()).contains("problem+json");
        assertThat(r.getResponse().getContentAsString()).doesNotContain("JWK").doesNotContain("refused").doesNotContain("eyJ");
        assertThat(GatewayFlowTest.SEEN.get()).isNull();
        assertThat(mvc.perform(get("/api/projects")).andReturn().getResponse().getStatus()).as("no credential at all is still a plain 401").isEqualTo(401);
    }
}
