package com.shashank.unifiedauth.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/** T081: authentication, route authorization and exchange events carry request id, mechanism, principal, audience and outcome, and never a secret. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(GatewayFlowTest.Stubs.class)
@ExtendWith(OutputCaptureExtension.class)
class GatewayEventsTest {

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        int port = GatewayFlowTest.UPSTREAM.getAddress().getPort();
        r.add("uagp.destinations.service-a", () -> "http://127.0.0.1:" + port + "/service-a");
        r.add("uagp.destinations.service-b", () -> "http://127.0.0.1:" + port + "/service-b");
        r.add("uagp.destinations.identity-api", () -> "http://127.0.0.1:" + port);
    }

    @Autowired MockMvc mvc;

    @Test
    void aSuccessfulCallEmitsAuthenticationAuthorizationAndExchangeEvents(CapturedOutput out) throws Exception {
        String token = GatewayFlowTest.user("project:read");
        mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + token).header("X-Request-ID", "event-request-1234")).andReturn();
        String log = out.getAll();
        assertThat(log).contains("event=authentication outcome=success", "mechanism_jwt", "principal=usr_00000000-0000-0000-0000-000000000001")
                .contains("event=route_authorization outcome=granted", "route_r01-projects")
                .contains("event=exchange outcome=issued", "audience_service-a", "requestId=event-request-1234");
        assertThat(log).doesNotContain(token).doesNotContain("INTERNAL-service-a").doesNotContain("eyJ");
    }

    @Test
    void refusalsAreRecordedWithTheReasonButNeverTheCredential(CapturedOutput out) throws Exception {
        String weak = GatewayFlowTest.user("openid");
        mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + weak)).andReturn();
        mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + weak.substring(0, weak.length() - 3) + "xyz")).andReturn();
        String log = out.getAll();
        assertThat(log).contains("event=route_authorization outcome=denied", "reason_insufficient_scope").contains("event=authentication outcome=failure", "mechanism_jwt");
        assertThat(log).doesNotContain(weak).doesNotContain("eyJ");
    }
}
