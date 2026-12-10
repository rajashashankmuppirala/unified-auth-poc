package com.shashank.unifiedauth.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/** T122: each application is served from its own host with a SPA fallback, a strict CSP and security headers; /api is untouched. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@org.springframework.context.annotation.Import(StaticResourcesTest.Stubs.class)
class StaticResourcesTest {

    @org.springframework.boot.test.context.TestConfiguration
    static class Stubs {
        @org.springframework.context.annotation.Bean org.springframework.security.oauth2.jwt.JwtDecoder jwtDecoder() { return token -> { throw new org.springframework.security.oauth2.jwt.JwtException("no tokens in this test"); }; }
        @org.springframework.context.annotation.Bean com.shashank.unifiedauth.gateway.exchange.TokenExchanger exchanger() { return (a, r) -> new com.shashank.unifiedauth.gateway.exchange.TokenExchanger.Result("INTERNAL", r.audience()); }
    }


    static Path root;

    @BeforeAll
    static void build() throws IOException {
        root = Files.createTempDirectory("uagp-static");
        for (String app : new String[] {"app-a", "app-b"}) {
            Path browser = Files.createDirectories(root.resolve(app).resolve("browser"));
            Files.writeString(browser.resolve("index.html"), "<html><body>" + app + "</body></html>");
            Files.writeString(browser.resolve("main-ABCDEFGH.js"), "console.log('" + app + "')");
        }
        Files.writeString(root.resolve("secret.txt"), "outside the application directories");
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws IOException {
        build();
        r.add("uagp.static.root", () -> root.toString());
    }

    @Autowired MockMvc mvc;

    private MvcResult getFrom(String host, String path) throws Exception {
        return mvc.perform(get(path).with(rq -> { rq.setServerName(host); return rq; })).andReturn();
    }

    @Test
    void eachHostServesItsOwnApplication() throws Exception {
        assertThat(getFrom("app-a.uagp.localhost", "/").getResponse().getContentAsString()).contains("app-a");
        assertThat(getFrom("app-b.uagp.localhost", "/").getResponse().getContentAsString()).contains("app-b");
        assertThat(getFrom("app-a.uagp.localhost", "/main-ABCDEFGH.js").getResponse().getContentAsString()).contains("app-a");
        assertThat(getFrom("app-b.uagp.localhost", "/main-ABCDEFGH.js").getResponse().getContentAsString()).contains("app-b");
    }

    @Test
    void clientRoutesFallBackToIndexAndMissingFilesAre404() throws Exception {
        assertThat(getFrom("app-a.uagp.localhost", "/callback").getResponse().getContentAsString()).contains("app-a");
        assertThat(getFrom("app-a.uagp.localhost", "/projects").getResponse().getStatus()).isEqualTo(200);
        assertThat(getFrom("app-a.uagp.localhost", "/missing.js").getResponse().getStatus()).isEqualTo(404);
    }

    @Test
    void responsesCarryTheStrictContentSecurityPolicyAndSecurityHeaders() throws Exception {
        var response = getFrom("app-a.uagp.localhost", "/").getResponse();
        String csp = response.getHeader("Content-Security-Policy");
        assertThat(csp).contains("script-src 'self'").contains("style-src 'self'").contains("object-src 'none'").contains("frame-ancestors 'none'")
                .contains("connect-src 'self' https://auth.uagp.localhost:9444");
        assertThat(csp).doesNotContain("unsafe-inline").doesNotContain("unsafe-eval").doesNotContain("*");
        assertThat(response.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(response.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-cache");
        assertThat(getFrom("app-a.uagp.localhost", "/main-ABCDEFGH.js").getResponse().getHeader("Cache-Control")).contains("immutable");
        assertThat(response.getContentType()).startsWith("text/html");
    }

    @Test
    void pathTraversalCannotLeaveTheApplicationDirectory() throws Exception {
        assertThat(getFrom("app-a.uagp.localhost", "/../secret.txt").getResponse().getStatus()).isNotEqualTo(200);
        assertThat(getFrom("app-a.uagp.localhost", "/%2e%2e/secret.txt").getResponse().getContentAsString()).doesNotContain("outside");
        assertThat(getFrom("app-a.uagp.localhost", "/../../secret.txt").getResponse().getContentAsString()).doesNotContain("outside");
    }

    @Test
    void unknownHostsGetNoApplicationAndApiIsNotServedAsStatic() throws Exception {
        assertThat(getFrom("localhost", "/").getResponse().getStatus()).isEqualTo(404);
        assertThat(getFrom("bff.uagp.localhost", "/").getResponse().getStatus()).isEqualTo(404);
        assertThat(getFrom("app-a.uagp.localhost", "/api/projects").getResponse().getStatus()).as("the API still demands a credential").isEqualTo(401);
        assertThat(mvc.perform(post("/").with(rq -> { rq.setServerName("app-a.uagp.localhost"); return rq; })).andReturn().getResponse().getStatus()).isEqualTo(404);
    }
}
