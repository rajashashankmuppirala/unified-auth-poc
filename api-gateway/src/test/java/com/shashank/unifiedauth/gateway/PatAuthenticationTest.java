package com.shashank.unifiedauth.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.shashank.unifiedauth.gateway.error.GatewayProblems;
import com.shashank.unifiedauth.gateway.principal.GatewayAuthentication;
import com.shashank.unifiedauth.gateway.principal.GatewayPrincipal;
import com.shashank.unifiedauth.gateway.security.PatAuthenticator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/** T107 and T108: PAT classification by prefix, no fallback, outage is 503, and PATs cannot reach identity routes. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import({GatewayFlowTest.Stubs.class, PatAuthenticationTest.PatStub.class})
class PatAuthenticationTest {

    static final String ACTIVE = "pat_0123456789abcdef_" + "A".repeat(43), INACTIVE = "pat_fedcba9876543210_" + "B".repeat(43), DOWN = "pat_1111111111111111_" + "C".repeat(43);
    static final List<String> JUDGED = new CopyOnWriteArrayList<>();

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        int port = GatewayFlowTest.UPSTREAM.getAddress().getPort();
        r.add("uagp.destinations.service-a", () -> "http://127.0.0.1:" + port + "/service-a");
        r.add("uagp.destinations.service-b", () -> "http://127.0.0.1:" + port + "/service-b");
        r.add("uagp.destinations.identity-api", () -> "http://127.0.0.1:" + port);
    }

    @TestConfiguration
    static class PatStub {
        @Bean PatAuthenticator patAuthenticator() {
            return token -> {
                JUDGED.add(token);
                if (token.equals(DOWN)) throw new GatewayProblems.AuthenticationUnavailable("down");
                if (!token.equals(ACTIVE)) throw new BadCredentialsException("inactive");
                var p = new GatewayPrincipal("usr_00000000-0000-0000-0000-000000000001", GatewayPrincipal.Type.USER, "pat", GatewayPrincipal.Mechanism.PAT, "patid_x", Set.of("project:read"), List.of("USER"), "pat", null);
                return new GatewayAuthentication(p, token, List.of(new SimpleGrantedAuthority("SCOPE_project:read")));
            };
        }
    }

    @Autowired MockMvc mvc;

    @BeforeEach void reset() { JUDGED.clear(); GatewayFlowTest.EXCHANGES.clear(); GatewayFlowTest.SEEN.set(null); }

    @Test
    void anActivePatIsAuthenticatedExchangedAndNeverForwarded() throws Exception {
        var r = mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + ACTIVE)).andReturn();
        assertThat(r.getResponse().getStatus()).as(r.getResponse().getContentAsString()).isEqualTo(200);
        assertThat(GatewayFlowTest.EXCHANGES).containsExactly("service-a|project:read|usr_00000000-0000-0000-0000-000000000001");
        assertThat(GatewayFlowTest.SEEN.get().get("Authorization")).containsExactly("Bearer INTERNAL-service-a");
        assertThat(GatewayFlowTest.SEEN.get().toString()).doesNotContain(ACTIVE);
    }

    @Test
    void aPatCannotReachIdentityRoutesOrExceedItsScopes() throws Exception {
        assertThat(mvc.perform(get("/api/pats").header(HttpHeaders.AUTHORIZATION, "Bearer " + ACTIVE)).andReturn().getResponse().getStatus()).as("identity routes are jwt-only").isEqualTo(403);
        assertThat(mvc.perform(post("/api/pats").header(HttpHeaders.AUTHORIZATION, "Bearer " + ACTIVE).contentType("application/json").content("{}")).andReturn().getResponse().getStatus()).isEqualTo(403);
        assertThat(mvc.perform(get("/api/admin/pats").header(HttpHeaders.AUTHORIZATION, "Bearer " + ACTIVE)).andReturn().getResponse().getStatus()).isEqualTo(403);
        assertThat(mvc.perform(post("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + ACTIVE).contentType("application/json").content("{}")).andReturn().getResponse().getStatus()).as("missing scope").isEqualTo(403);
        assertThat(GatewayFlowTest.EXCHANGES).isEmpty();
    }

    @Test
    void anInactivePatIs401WithNoFallbackAndAnOutageIs503() throws Exception {
        var inactive = mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + INACTIVE)).andReturn();
        assertThat(inactive.getResponse().getStatus()).isEqualTo(401);
        assertThat(inactive.getResponse().getHeader("WWW-Authenticate")).contains("invalid_token");
        var down = mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + DOWN)).andReturn();
        assertThat(down.getResponse().getStatus()).isEqualTo(503);
        assertThat(down.getResponse().getHeader("Retry-After")).isNotNull();
        assertThat(GatewayFlowTest.EXCHANGES).as("nothing was exchanged or forwarded").isEmpty();
        assertThat(GatewayFlowTest.SEEN.get()).isNull();
    }

    @Test
    void thePatPathAndTheJwtPathAreKeptApart() throws Exception {
        mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + GatewayFlowTest.user("project:read"))).andReturn();
        assertThat(JUDGED).as("a JWT never reaches PAT introspection").isEmpty();
        mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + INACTIVE)).andReturn();
        assertThat(JUDGED).containsExactly(INACTIVE);
        var notPat = mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer PAT_" + ACTIVE.substring(4))).andReturn();
        assertThat(notPat.getResponse().getStatus()).as("a differently-cased prefix is just an invalid JWT").isEqualTo(401);
    }
}
