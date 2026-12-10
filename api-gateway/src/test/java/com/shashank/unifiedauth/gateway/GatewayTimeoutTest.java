package com.shashank.unifiedauth.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import com.shashank.unifiedauth.gateway.exchange.TokenExchanger;
import com.shashank.unifiedauth.gateway.security.jwt.ExternalJwtValidators;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.time.Duration;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/** T079: a service that answers too slowly is a 504 problem+json with no internal detail. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(GatewayTimeoutTest.Slow.class)
class GatewayTimeoutTest {

    static final HttpServer SLOW;
    static {
        try {
            SLOW = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            SLOW.createContext("/", ex -> { try { Thread.sleep(1500); } catch (InterruptedException ignored) { } ex.sendResponseHeaders(200, -1); ex.close(); });
            SLOW.start();
        } catch (Exception e) { throw new ExceptionInInitializerError(e); }
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) { r.add("uagp.destinations.service-a", () -> "http://127.0.0.1:" + SLOW.getAddress().getPort() + "/service-a"); }

    @AfterAll static void stop() { SLOW.stop(0); }

    @TestConfiguration
    static class Slow {
        @Bean JwtDecoder jwtDecoder() throws Exception {
            NimbusJwtDecoder d = NimbusJwtDecoder.withPublicKey(GatewayFlowTest.KEY.toRSAPublicKey()).signatureAlgorithm(SignatureAlgorithm.RS256).validateType(false).build();
            d.setJwtValidator(ExternalJwtValidators.forIssuer("https://auth.uagp.localhost:9444"));
            return d;
        }
        @Bean TokenExchanger exchanger() { return (a, r) -> new TokenExchanger.Result("INTERNAL", r.audience()); }
        /** Gateway MVC applies this factory to its proxy client, as OutboundSslConfig does in the container (with the FR-060 timeouts) */
        @Bean ClientHttpRequestFactory shortReadTimeout() {
            JdkClientHttpRequestFactory f = new JdkClientHttpRequestFactory(HttpClient.newBuilder().connectTimeout(Duration.ofMillis(500)).build());
            f.setReadTimeout(Duration.ofMillis(300));
            return f;
        }
    }

    @Autowired MockMvc mvc;

    @Test
    void aSlowServiceIsA504WithNoInternalDetail() throws Exception {
        long start = System.nanoTime();
        var r = mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + GatewayFlowTest.user("project:read"))).andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(504);
        assertThat(r.getResponse().getContentType()).contains("problem+json");
        assertThat(r.getResponse().getContentAsString()).doesNotContain("Exception").doesNotContain("127.0.0.1").doesNotContain("INTERNAL");
        assertThat(Duration.ofNanos(System.nanoTime() - start)).as("the Gateway gave up at its own timeout, not the service's").isLessThan(Duration.ofMillis(1400));
    }
}
