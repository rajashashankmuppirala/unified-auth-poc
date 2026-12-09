package com.shashank.unifiedauth.reports;

import static com.shashank.unifiedauth.reports.TestSupport.ALICE;
import static com.shashank.unifiedauth.reports.TestSupport.BOB;
import static com.shashank.unifiedauth.reports.TestSupport.CAROL;
import static com.shashank.unifiedauth.reports.TestSupport.GATEWAY;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** T068 with real RS256 tokens, the service's real validators and caller check. */
@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:svc-b;DB_CLOSE_DELAY=-1")
@AutoConfigureMockMvc
@Import(TestSupport.Keys.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class ReportControllerTest {

    static final List<String> READ = List.of("report:read"), GEN = List.of("report:read", "report:generate"), ADMIN = List.of("report:read", "report:generate", "report:admin");
    @Autowired MockMvc mvc;

    MvcResult call(MockHttpServletRequestBuilder b, String token) throws Exception {
        if (token != null) b.header(HttpHeaders.AUTHORIZATION, "Bearer " + token);
        return mvc.perform(b.with(GATEWAY)).andReturn();
    }
    String body(MvcResult r) throws Exception { return r.getResponse().getContentAsString(); }

    @Test
    void unauthenticatedAndWrongWorkloadRequestsAreRefused() throws Exception {
        assertThat(call(get("/api/reports"), null).getResponse().getStatus()).isEqualTo(401);
        String token = TestSupport.user(ALICE, READ, "USER");
        assertThat(mvc.perform(get("/api/reports").header(HttpHeaders.AUTHORIZATION, "Bearer " + token).with(TestSupport.from("intruder"))).andReturn().getResponse().getStatus()).isEqualTo(403);
        assertThat(call(get("/api/reports"), TestSupport.sign(TestSupport.claims("service-a", ALICE, false, READ, List.of("USER")).build())).getResponse().getStatus()).as("a Service A token is not valid at Service B").isEqualTo(401);
    }

    @Test
    void usersSeeTheirOwnAndPublishedReportsAndMachinesOnlyPublishedOnes() throws Exception {
        assertThat(body(call(get("/api/reports"), TestSupport.user(ALICE, READ, "USER")))).contains("rpt-alice-1", "rpt-alice-2", "rpt-carol-1").doesNotContain("rpt-bob-1");
        MvcResult machine = call(get("/api/reports"), TestSupport.machine(READ));
        assertThat(machine.getResponse().getStatus()).isEqualTo(200);
        assertThat(body(machine)).contains("rpt-alice-2", "rpt-carol-1").doesNotContain("rpt-alice-1").doesNotContain("rpt-bob-1");
        assertThat(call(get("/api/reports/rpt-alice-1"), TestSupport.machine(READ)).getResponse().getStatus()).isEqualTo(404);
        assertThat(call(get("/api/reports/rpt-bob-1"), TestSupport.user(ALICE, READ, "USER")).getResponse().getStatus()).isEqualTo(404);
        assertThat(call(get("/api/reports/rpt-carol-1"), TestSupport.machine(READ)).getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void generationIsForUsersWithTheScopeAndTheOwnerIsTheSubject() throws Exception {
        MvcResult ok = call(post("/api/reports/generate").contentType(MediaType.APPLICATION_JSON).content("{\"projectId\":\"prj-alice-1\",\"title\":\"Quarterly\"}"), TestSupport.user(BOB, GEN, "USER"));
        assertThat(ok.getResponse().getStatus()).isEqualTo(201);
        assertThat(body(ok)).contains("\"ownerId\":\"" + BOB + "\"").contains("\"projectId\":\"prj-alice-1\"").contains("\"visibility\":\"PRIVATE\"").contains("\"createdByActor\":null");
        assertThat(call(post("/api/reports/generate").contentType(MediaType.APPLICATION_JSON).content("{\"title\":\"x\"}"), TestSupport.user(BOB, READ, "VIEWER")).getResponse().getStatus()).as("a viewer cannot generate").isEqualTo(403);
        assertThat(call(post("/api/reports/generate").contentType(MediaType.APPLICATION_JSON).content("{\"title\":\"x\"}"), TestSupport.machine(GEN)).getResponse().getStatus()).as("machines cannot generate").isEqualTo(403);
        assertThat(call(post("/api/reports/generate").contentType(MediaType.APPLICATION_JSON).content("{\"title\":\"x\",\"ownerId\":\"" + ALICE + "\"}"), TestSupport.user(BOB, GEN, "USER")).getResponse().getStatus()).as("owner cannot be injected").isEqualTo(400);
    }

    @Test
    void generationInputIsValidated() throws Exception {
        String bob = TestSupport.user(BOB, GEN, "USER");
        for (String bad : new String[] {"{}", "{\"title\":\"\"}", "{\"title\":\"" + "t".repeat(161) + "\"}", "{\"title\":\"t\",\"projectId\":\"" + "p".repeat(21) + "\"}"}) {
            assertThat(call(post("/api/reports/generate").contentType(MediaType.APPLICATION_JSON).content(bad), bob).getResponse().getStatus()).as(bad).isEqualTo(400);
        }
        assertThat(call(post("/api/reports/generate").contentType(MediaType.APPLICATION_JSON).content("{\"title\":\"" + "t".repeat(160) + "\"}"), bob).getResponse().getStatus()).isEqualTo(201);
    }

    @Test
    void aProjectIdIsNeverAuthority() throws Exception {
        // Bob names Alice's project; nothing about Alice's project becomes visible or writable to him
        MvcResult r = call(post("/api/reports/generate").contentType(MediaType.APPLICATION_JSON).content("{\"projectId\":\"prj-alice-1\",\"title\":\"sneaky\"}"), TestSupport.user(BOB, GEN, "USER"));
        assertThat(body(r)).contains("\"ownerId\":\"" + BOB + "\"");
        assertThat(call(get("/api/reports/rpt-alice-1"), TestSupport.user(BOB, READ, "USER")).getResponse().getStatus()).isEqualTo(404);
    }

    @Test
    void purgeNeedsTheAdminScopeAndTheAdminRole() throws Exception {
        assertThat(call(post("/api/admin/reports/rpt-alice-2/purge"), TestSupport.user(ALICE, ADMIN, "USER")).getResponse().getStatus()).isEqualTo(403);
        assertThat(call(post("/api/admin/reports/rpt-alice-2/purge"), TestSupport.user(CAROL, GEN, "ADMIN")).getResponse().getStatus()).isEqualTo(403);
        assertThat(call(post("/api/admin/reports/rpt-nope/purge"), TestSupport.user(CAROL, ADMIN, "ADMIN")).getResponse().getStatus()).isEqualTo(404);
        assertThat(call(post("/api/admin/reports/rpt-carol-1/purge"), TestSupport.user(CAROL, ADMIN, "ADMIN")).getResponse().getStatus()).isEqualTo(200);
        assertThat(call(get("/api/reports/rpt-carol-1"), TestSupport.user(CAROL, READ, "ADMIN")).getResponse().getStatus()).isEqualTo(404);
    }

    @Test
    void aServiceATokenForADelegatedCallRecordsTheActor() throws Exception {
        String delegated = TestSupport.sign(TestSupport.claims("service-b", ALICE, false, GEN, List.of("USER")).claim("client_id", "service-a").claim("act", java.util.Map.of("sub", "service-a")).build());
        MvcResult r = mvc.perform(post("/api/reports/generate").contentType(MediaType.APPLICATION_JSON).content("{\"title\":\"delegated\"}").header(HttpHeaders.AUTHORIZATION, "Bearer " + delegated).with(TestSupport.from("service-a"))).andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(201);
        assertThat(body(r)).contains("\"createdByActor\":\"service-a\"");
        MvcResult wrongPresenter = mvc.perform(post("/api/reports/generate").contentType(MediaType.APPLICATION_JSON).content("{\"title\":\"x\"}").header(HttpHeaders.AUTHORIZATION, "Bearer " + delegated).with(GATEWAY)).andReturn();
        assertThat(wrongPresenter.getResponse().getStatus()).as("the gateway cannot present Service A's token").isEqualTo(403);
    }
}
