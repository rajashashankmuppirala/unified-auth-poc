package com.shashank.unifiedauth.gateway.metrics;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import com.shashank.unifiedauth.gateway.GatewayFlowTest;
import io.micrometer.core.instrument.MeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/** T171 (FR-050): development metrics exist, are restricted, and carry no identifier. */
@SpringBootTest(properties = "MANAGEMENT_PASSWORD=test-only-ops-password")
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(GatewayFlowTest.Stubs.class)
class MetricsTest {

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        int port = GatewayFlowTest.UPSTREAM.getAddress().getPort();
        r.add("uagp.destinations.service-a", () -> "http://127.0.0.1:" + port + "/service-a");
        r.add("uagp.destinations.service-b", () -> "http://127.0.0.1:" + port + "/service-b");
        r.add("uagp.destinations.identity-api", () -> "http://127.0.0.1:" + port);
    }

    @Autowired MockMvc mvc;
    @Autowired MeterRegistry registry;

    @Test
    void healthIsOpenAndSaysLittleEverythingElseNeedsTheOperationsCredential() throws Exception {
        var health = mvc.perform(get("/actuator/health")).andReturn().getResponse();
        assertThat(health.getStatus()).isEqualTo(200);
        assertThat(health.getContentAsString()).doesNotContain("components").doesNotContain("details").doesNotContain("diskSpace");
        assertThat(mvc.perform(get("/actuator/metrics")).andReturn().getResponse().getStatus()).isEqualTo(401);
        assertThat(mvc.perform(get("/actuator/prometheus")).andReturn().getResponse().getStatus()).isEqualTo(401);
        assertThat(mvc.perform(get("/actuator/metrics").with(httpBasic("ops", "wrong"))).andReturn().getResponse().getStatus()).isEqualTo(401);
        assertThat(mvc.perform(get("/actuator/metrics").with(httpBasic("someone", "test-only-ops-password"))).andReturn().getResponse().getStatus()).isEqualTo(401);
        assertThat(mvc.perform(get("/actuator/metrics").with(httpBasic("ops", "test-only-ops-password"))).andReturn().getResponse().getStatus()).isEqualTo(200);
        assertThat(mvc.perform(get("/actuator/prometheus").with(httpBasic("ops", "test-only-ops-password"))).andReturn().getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void noOtherEndpointIsReachableEvenWithTheCredential() throws Exception {
        for (String endpoint : new String[] {"env", "beans", "heapdump", "threaddump", "loggers", "configprops", "mappings", "info", "sessions", "shutdown", "httpexchanges"}) {
            int status = mvc.perform(get("/actuator/" + endpoint).with(httpBasic("ops", "test-only-ops-password"))).andReturn().getResponse().getStatus();
            assertThat(status).as(endpoint).isIn(403, 404);
        }
    }

    @Test
    void exchangesAndDenialsAreCountedWithOnlyFixedTagValuesAndNoIdentifiers() throws Exception {
        mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + GatewayFlowTest.user("openid", "project:read"))).andReturn();             // one issued exchange
        mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + GatewayFlowTest.user("openid", "report:read"))).andReturn();              // one insufficient_scope denial
        assertThat(registry.find("uagp.gateway.exchange").tag("outcome", "issued").timer()).isNotNull().satisfies(t -> assertThat(t.count()).isGreaterThanOrEqualTo(1));
        assertThat(registry.find("uagp.gateway.denials").tag("reason", "insufficient_scope").counter()).isNotNull();
        String all = mvc.perform(get("/actuator/prometheus").with(httpBasic("ops", "test-only-ops-password"))).andReturn().getResponse().getContentAsString();
        assertThat(all).contains("uagp_gateway_exchange_seconds_count").contains("uagp_gateway_denials_total");
        assertThat(all).doesNotContain("usr_").doesNotContain("pat_").doesNotContain("eyJ").doesNotContain("alice").doesNotContain("spa-app").doesNotContain("Bearer");
        registry.getMeters().stream().filter(m -> m.getId().getName().startsWith("uagp.")).forEach(m ->
                m.getId().getTags().forEach(tag -> assertThat(tag.getValue()).as(m.getId().getName() + " tag " + tag.getKey()).matches("issued|refused|unavailable|active|inactive|hit|miss|[a-z_]+|api-gateway")));
    }
}
