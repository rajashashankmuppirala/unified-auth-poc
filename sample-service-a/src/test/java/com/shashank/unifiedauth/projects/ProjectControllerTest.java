package com.shashank.unifiedauth.projects;

import static com.shashank.unifiedauth.projects.TestSupport.ALICE;
import static com.shashank.unifiedauth.projects.TestSupport.BOB;
import static com.shashank.unifiedauth.projects.TestSupport.CAROL;
import static com.shashank.unifiedauth.projects.TestSupport.GATEWAY;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

import java.time.Instant;
import java.util.Date;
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

/** T067 with real RS256 tokens, the service's real validators, the real caller (certificate) check, and the real method security. */
@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:svc-a;DB_CLOSE_DELAY=-1")
@AutoConfigureMockMvc
@Import(TestSupport.Keys.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class ProjectControllerTest {

    static final List<String> READ = List.of("project:read"), WRITE = List.of("project:read", "project:write"), ADMIN = List.of("project:read", "project:write", "project:admin");
    @Autowired MockMvc mvc;

    MvcResult call(MockHttpServletRequestBuilder b, String token) throws Exception {
        if (token != null) b.header(HttpHeaders.AUTHORIZATION, "Bearer " + token);
        return mvc.perform(b.with(GATEWAY)).andReturn();
    }

    String body(MvcResult r) throws Exception { return r.getResponse().getContentAsString(); }

    @Test
    void noTokenIsAJson401WithABearerChallenge() throws Exception {
        MvcResult r = call(get("/api/projects"), null);
        assertThat(r.getResponse().getStatus()).isEqualTo(401);
        assertThat(r.getResponse().getHeader("WWW-Authenticate")).startsWith("Bearer");
        assertThat(r.getResponse().getContentType()).contains("problem+json");
        assertThat(r.getResponse().getHeader("Location")).isNull();
    }

    @Test
    void aValidTokenWithoutTheGatewaysCertificateIsRefused() throws Exception {
        String token = TestSupport.user(ALICE, READ, "USER");
        for (var who : new String[] {"service-b", "intruder"}) {
            assertThat(mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + token).with(TestSupport.from(who))).andReturn().getResponse().getStatus()).as(who).isEqualTo(403);
        }
        assertThat(mvc.perform(get("/api/projects").header(HttpHeaders.AUTHORIZATION, "Bearer " + token)).andReturn().getResponse().getStatus()).as("no certificate at all").isEqualTo(403);
    }

    @Test
    void invalidTokensAreRefusedWithoutDetail() throws Exception {
        String good = TestSupport.user(ALICE, READ, "USER");
        String tampered = good.substring(0, good.length() - 4) + (good.endsWith("AAAA") ? "BBBB" : "AAAA");
        String wrongAudience = TestSupport.sign(TestSupport.claims("service-b", ALICE, false, READ, List.of("USER")).build());
        String external = TestSupport.sign(TestSupport.claims("gateway-api", ALICE, false, READ, List.of("USER")).claim("token_use", "external").build());
        String expired = TestSupport.sign(TestSupport.claims("service-a", ALICE, false, READ, List.of("USER")).issueTime(Date.from(Instant.now().minusSeconds(900))).notBeforeTime(Date.from(Instant.now().minusSeconds(900))).expirationTime(Date.from(Instant.now().minusSeconds(600))).build());
        String wrongType = TestSupport.sign(TestSupport.claims("service-a", ALICE, false, READ, List.of("USER")).build(), "JWT");
        String unknownCaller = TestSupport.sign(TestSupport.claims("service-a", ALICE, false, READ, List.of("USER")).claim("client_id", "service-b").build());
        for (String bad : new String[] {tampered, wrongAudience, external, expired, wrongType, unknownCaller, "not-a-jwt", "a.b.c"}) {
            MvcResult r = call(get("/api/projects"), bad);
            assertThat(r.getResponse().getStatus()).isEqualTo(401);
            assertThat(body(r)).doesNotContain("eyJ").doesNotContain("expired").doesNotContain("audience").doesNotContain("client_id");
        }
        assertThat(call(get("/api/projects"), good).getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void usersSeeTheirOwnAndPublishedProjectsAndMachinesOnlyPublishedOnes() throws Exception {
        String alice = body(call(get("/api/projects"), TestSupport.user(ALICE, READ, "USER")));
        assertThat(alice).contains("prj-alice-1", "prj-alice-2", "prj-carol-1").doesNotContain("prj-bob-1");
        String machine = body(call(get("/api/projects"), TestSupport.machine(READ)));
        assertThat(machine).contains("prj-alice-2", "prj-carol-1").doesNotContain("prj-alice-1").doesNotContain("prj-bob-1");
    }

    @Test
    void anInvisibleProjectIsA404AndAVisibleOneNotOwnedIsA403OnWrite() throws Exception {
        String alice = TestSupport.user(ALICE, WRITE, "USER");
        assertThat(call(get("/api/projects/prj-bob-1"), alice).getResponse().getStatus()).isEqualTo(404);
        assertThat(call(get("/api/projects/prj-carol-1"), alice).getResponse().getStatus()).isEqualTo(200);
        MvcResult r = call(put("/api/projects/prj-carol-1").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"x\",\"version\":0}"), alice);
        assertThat(r.getResponse().getStatus()).isEqualTo(403);
        assertThat(call(put("/api/projects/prj-bob-1").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"x\",\"version\":0}"), alice).getResponse().getStatus()).as("invisible stays invisible").isEqualTo(404);
        assertThat(call(get("/api/projects/prj-alice-1"), TestSupport.machine(READ)).getResponse().getStatus()).isEqualTo(404);
    }

    @Test
    void scopeIsEnforcedAtTheService() throws Exception {
        String viewer = TestSupport.user(ALICE, READ, "VIEWER");
        assertThat(call(post("/api/projects").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"n\"}"), viewer).getResponse().getStatus()).isEqualTo(403);
        String noProjectScope = TestSupport.user(ALICE, List.of("report:read"), "USER");
        assertThat(call(get("/api/projects"), noProjectScope).getResponse().getStatus()).as("a carried report scope grants nothing here").isEqualTo(403);
    }

    @Test
    void theOwnerIsTheTokenSubjectAndAnInjectedOwnerIsRejected() throws Exception {
        String bob = TestSupport.user(BOB, WRITE, "USER");
        MvcResult created = call(post("/api/projects").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"  Mine  \",\"description\":\"d\"}"), bob);
        assertThat(created.getResponse().getStatus()).isEqualTo(201);
        assertThat(body(created)).contains("\"ownerId\":\"" + BOB + "\"").contains("\"name\":\"Mine\"").contains("\"visibility\":\"PRIVATE\"").contains("\"version\":0");
        assertThat(call(post("/api/projects").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"n\",\"ownerId\":\"" + ALICE + "\"}"), bob).getResponse().getStatus()).isEqualTo(400);
        assertThat(call(post("/api/projects").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"n\"}"), TestSupport.machine(WRITE)).getResponse().getStatus()).as("machines cannot create").isEqualTo(403);
    }

    @Test
    void inputIsValidated() throws Exception {
        String alice = TestSupport.user(ALICE, WRITE, "USER");
        for (String bad : new String[] {"{}", "{\"name\":\"\"}", "{\"name\":\"" + "x".repeat(121) + "\"}", "{\"name\":\"n\",\"description\":\"" + "d".repeat(2001) + "\"}", "{\"name\":\"n\",\"visibility\":\"SECRET\"}", "not json"}) {
            assertThat(call(post("/api/projects").contentType(MediaType.APPLICATION_JSON).content(bad), alice).getResponse().getStatus()).as(bad).isEqualTo(400);
        }
        assertThat(call(post("/api/projects").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"" + "x".repeat(120) + "\",\"description\":\"" + "d".repeat(2000) + "\"}"), alice).getResponse().getStatus()).isEqualTo(201);
    }

    @Test
    void updateUsesOptimisticLockingAndRefusesArchivedProjects() throws Exception {
        String carol = TestSupport.user(CAROL, ADMIN, "ADMIN");
        String id = body(call(post("/api/projects").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"v\"}"), carol)).replaceAll(".*\"id\":\"([^\"]+)\".*", "$1");
        MvcResult ok = call(put("/api/projects/" + id).contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"v2\",\"version\":0}"), carol);
        assertThat(ok.getResponse().getStatus()).isEqualTo(200);
        assertThat(body(ok)).contains("\"version\":1");
        assertThat(call(put("/api/projects/" + id).contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"stale\",\"version\":0}"), carol).getResponse().getStatus()).isEqualTo(409);
        assertThat(call(put("/api/projects/" + id).contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"nov\"}"), carol).getResponse().getStatus()).isEqualTo(400);
        assertThat(call(post("/api/admin/projects/" + id + "/archive"), carol).getResponse().getStatus()).isEqualTo(200);
        assertThat(call(put("/api/projects/" + id).contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"late\",\"version\":2}"), carol).getResponse().getStatus()).isEqualTo(409);
    }

    @Test
    void archiveNeedsTheAdminScopeAndTheAdminRole() throws Exception {
        assertThat(call(post("/api/admin/projects/prj-alice-2/archive"), TestSupport.user(ALICE, ADMIN, "USER")).getResponse().getStatus()).as("scope without the role").isEqualTo(403);
        assertThat(call(post("/api/admin/projects/prj-alice-2/archive"), TestSupport.user(CAROL, WRITE, "ADMIN")).getResponse().getStatus()).as("role without the scope").isEqualTo(403);
        assertThat(call(post("/api/admin/projects/prj-nope/archive"), TestSupport.user(CAROL, ADMIN, "ADMIN")).getResponse().getStatus()).isEqualTo(404);
        assertThat(call(post("/api/admin/projects/prj-carol-1/archive"), TestSupport.user(CAROL, ADMIN, "ADMIN")).getResponse().getStatus()).isEqualTo(200);
        assertThat(call(post("/api/admin/projects/prj-carol-1/archive"), TestSupport.user(CAROL, ADMIN, "ADMIN")).getResponse().getStatus()).as("one-way").isEqualTo(409);
    }

    @Test
    void demoContextReportsTheValidatedIdentityAndNeverATokenOrClaimSet() throws Exception {
        String token = TestSupport.user(ALICE, List.of("project:read", "report:read"), "USER");
        MvcResult r = call(get("/api/demo/context").header("X-Request-ID", "demo-request-1234").header("X-User-Id", BOB).header("X-Principal", "carol"), token);
        String b = body(r);
        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        assertThat(b).contains("\"principalId\":\"" + ALICE + "\"").contains("\"principalType\":\"user\"").contains("\"audience\":\"service-a\"").contains("\"actor\":\"api-gateway\"")
                .contains("\"requestId\":\"demo-request-1234\"").contains("\"mechanism\":\"interactive\"").contains("\"certificateBound\":false").doesNotContain("eyJ").doesNotContain(BOB).doesNotContain("carol");
        assertThat(r.getResponse().getHeader("X-Request-ID")).isEqualTo("demo-request-1234");
    }
}
