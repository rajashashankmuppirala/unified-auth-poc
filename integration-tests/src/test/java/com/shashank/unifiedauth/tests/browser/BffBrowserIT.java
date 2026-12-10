package com.shashank.unifiedauth.tests.browser;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.Locator;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.options.Cookie;
import com.microsoft.playwright.options.SameSiteAttribute;
import com.shashank.unifiedauth.tests.browser.support.Browsers;
import com.shashank.unifiedauth.tests.browser.support.Pages;
import com.shashank.unifiedauth.tests.browser.support.Pages.Trace;
import com.shashank.unifiedauth.tests.support.Gateway;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T164: BFF mode in a real browser: sign-in (local and federated), cookie flags, no token anywhere, CSRF failure, logout, and a side-by-side comparison with the direct SPA. */
@Tag("browser")
class BffBrowserIT {

    @BeforeAll
    static void onlyInBffMode() { assumeTrue("true".equals(System.getenv("UAGP_BFF")), "needs UAGP_BFF=true"); }

    private static Cookie cookie(BrowserContext ctx, String name) {
        return ctx.cookies(Pages.APP_BFF).stream().filter(c -> c.name.equals(name)).findFirst().orElse(null);
    }

    private static String unique() { return "bff-" + Long.toString(System.nanoTime(), 36); }

    @Test
    void localSignInGivesAHardenedSessionCookieAndTheBrowserNeverSeesAnyOAuthToken() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            Pages.signInBff(page, trace, "alice", env("USER_ALICE_PASSWORD"), false);
            assertThat(page.innerText("[data-testid=mode-name]")).isEqualTo("BFF mode");
            assertThat(page.innerText("[data-testid=status-roles]")).isEqualTo("USER");
            assertThat(page.innerText("[data-testid=status-scopes]")).contains("project:read", "pat:manage");

            Cookie session = cookie(ctx, "__Host-uagp-bff");
            assertThat(session).as("the session cookie").isNotNull();
            assertThat(session.secure).isTrue();
            assertThat(session.httpOnly).isTrue();
            assertThat(session.sameSite).isEqualTo(SameSiteAttribute.LAX);
            assertThat(session.path).isEqualTo("/");
            assertThat(session.domain).as("host-only cookie (no Domain attribute)").isEqualTo("bff.uagp.localhost");
            Cookie xsrf = cookie(ctx, "XSRF-TOKEN");
            assertThat(xsrf).isNotNull();
            assertThat(xsrf.httpOnly).as("Angular must be able to read the CSRF cookie").isFalse();
            assertThat(String.valueOf(page.evaluate("() => document.cookie"))).as("script cannot read the session cookie").doesNotContain("__Host-uagp-bff").contains("XSRF-TOKEN");

            page.click("[data-testid=nav-projects]");
            Pages.awaitSelector(page, "[data-testid=projects]");
            page.click("[data-testid=nav-pats]");
            Pages.awaitSelector(page, "[data-testid=pats]");

            assertThat(trace.tokenRequests).as("the browser never talks to the token endpoint: the Gateway does").isEmpty();
            assertThat(trace.revokeRequests).isEmpty();
            assertThat(trace.apiRequests).isNotEmpty().allSatisfy(c -> {
                assertThat(c.url()).startsWith(Pages.APP_BFF + "/ui-api/");
                assertThat(c.requestHeaders()).as("no Authorization header: the browser has no token to send").doesNotContainKey("authorization");
            });
            List<String> everything = trace.readableBodies();
            assertThat(everything).isNotEmpty();
            for (String body : everything) assertThat(Pages.jwtsIn(body)).as("no token-shaped value in any response body").isEmpty();
            String dump = Pages.storageDump(page);
            assertThat(Pages.jwtsIn(dump + page.content() + page.innerText("body"))).isEmpty();
            assertThat(page.evaluate("() => localStorage.length")).isEqualTo(0);
            assertThat(Pages.sessionStorageKeys(page)).as("nothing in session storage either").allMatch(k -> k.startsWith("uagp.bff"));
            assertThat(trace.consoleErrors.stream().filter(m -> Pages.JWT.matcher(m).find())).isEmpty();
        }
    }

    @Test
    void businessOperationsWorkThroughTheSessionAndTheXsrfTokenIsAddedAutomatically() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            Pages.signInBff(page, trace, "alice", env("USER_ALICE_PASSWORD"), false);
            page.click("[data-testid=nav-projects]");
            Pages.awaitSelector(page, "[data-testid=projects]");
            String name = unique();
            page.fill("[data-testid=project-name]", name);
            page.click("[data-testid=project-save]");
            Pages.awaitSelector(page, "[data-testid=notice] >> text=Project created");
            Locator row = page.locator("tr[data-testid^='project-']").filter(new Locator.FilterOptions().setHasText(name));
            row.first().waitFor();
            String id = row.getAttribute("data-testid").substring("project-".length());
            page.click("[data-testid='generate-" + id + "']");
            Pages.awaitSelector(page, "[data-testid=panel-actor] >> text=service-a");
            var post = trace.apiRequests.stream().filter(c -> c.method().equals("POST")).toList();
            assertThat(post).isNotEmpty().allSatisfy(c -> assertThat(c.requestHeaders()).as("Angular adds the XSRF header by itself").containsKey("x-xsrf-token"));
        }
    }

    @Test
    void aChangeWithoutTheCsrfTokenIsRefusedInTheBrowserToo() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Pages.signInBff(page, Trace.attach(page), "alice", env("USER_ALICE_PASSWORD"), false);
            Object status = page.evaluate("async () => (await fetch('/ui-api/projects', {method: 'POST', credentials: 'include', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({name: 'forged', visibility: 'PRIVATE'})})).status");
            assertThat(((Number) status).intValue()).as("a forged cross-site style request carries the cookie but not the token").isEqualTo(403);
            Object wrong = page.evaluate("async () => (await fetch('/ui-api/projects', {method: 'POST', credentials: 'include', headers: {'Content-Type': 'application/json', 'X-XSRF-TOKEN': 'guess'}, body: JSON.stringify({name: 'forged', visibility: 'PRIVATE'})})).status");
            assertThat(((Number) wrong).intValue()).isEqualTo(403);
            Object read = page.evaluate("async () => (await fetch('/ui-api/projects', {credentials: 'include'})).status");
            assertThat(((Number) read).intValue()).as("reads need no token").isEqualTo(200);
        }
    }

    @Test
    void federatedSignInWorksInBffModeToo() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            Pages.signInBff(page, trace, "erin", env("KC_USER_ERIN_PASSWORD"), true);
            assertThat(page.innerText("[data-testid=status-roles]")).isEqualTo("VIEWER");
            assertThat(trace.responses.stream().anyMatch(r -> r.url().contains("idp.uagp.localhost"))).isTrue();
            assertThat(cookie(ctx, "__Host-uagp-bff")).isNotNull();
            assertThat(trace.tokenRequests).isEmpty();
        }
    }

    @Test
    void logoutEndsTheSessionTheOldCookieStopsWorkingAndSingleSignOnEnds() throws Exception {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            Pages.signInBff(page, trace, "alice", env("USER_ALICE_PASSWORD"), false);
            String old = cookie(ctx, "__Host-uagp-bff").value;
            page.click("[data-testid=logout-bff]");
            page.waitForURL(u -> u.startsWith(Pages.APP_BFF + "/"));
            Pages.awaitSelector(page, "[data-testid=login]");
            assertThat(trace.responses.stream().anyMatch(r -> r.url().startsWith(Pages.AUTH + "/connect/logout"))).as("central logout followed").isTrue();

            HttpRequest req = HttpRequest.newBuilder(URI.create(Pages.APP_BFF + "/bff/session")).header("Cookie", "__Host-uagp-bff=" + old).GET().build();
            HttpResponse<String> replay = com.shashank.unifiedauth.tests.support.HttpClients.client().send(req, HttpResponse.BodyHandlers.ofString());
            assertThat(replay.body()).as("the old cookie is not a session any more").contains("\"authenticated\":false");

            Page fresh = ctx.newPage();
            Trace freshTrace = Trace.attach(fresh);
            fresh.navigate(Pages.APP_BFF + "/");
            Pages.awaitSelector(fresh, "[data-testid=login]");
            fresh.click("[data-testid=signin-local]");
            Pages.awaitSelector(fresh, "#username");
            assertThat(freshTrace.signInPageVisits).as("single sign-on ended with the BFF logout").isNotEmpty();
        }
    }

    @Test
    void bothModesShareOneSignOnAndDifferInWhatTheBrowserHolds() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page spa = ctx.newPage();
            Trace spaTrace = Trace.attach(spa);
            Pages.signInLocal(spa, spaTrace, Pages.APP_A, "alice", env("USER_ALICE_PASSWORD"));
            spa.click("[data-testid=nav-projects]");
            Pages.awaitSelector(spa, "[data-testid=projects]");

            Page bff = ctx.newPage();
            Trace bffTrace = Trace.attach(bff);
            Pages.signInBffWithExistingSession(bff);
            bff.click("[data-testid=nav-projects]");
            Pages.awaitSelector(bff, "[data-testid=projects]");
            assertThat(bffTrace.signInPageVisits).as("BFF mode reuses the central session the SPA created").isEmpty();

            assertThat(spa.innerText("[data-testid=mode-name]")).isEqualTo("Direct SPA mode");
            assertThat(bff.innerText("[data-testid=mode-name]")).isEqualTo("BFF mode");
            assertThat(spaTrace.apiRequests).isNotEmpty().allSatisfy(c -> {
                assertThat(c.url()).contains("/api/").doesNotContain("/ui-api/");
                assertThat(c.requestHeaders().get("authorization")).as("the SPA holds a token and sends it").startsWith("Bearer ");
            });
            assertThat(bffTrace.apiRequests).isNotEmpty().allSatisfy(c -> {
                assertThat(c.url()).contains("/ui-api/");
                assertThat(c.requestHeaders()).as("the BFF page holds no token").doesNotContainKey("authorization");
            });
            assertThat(spaTrace.tokenRequests).as("the SPA exchanges its own code in the browser").hasSize(1);
            assertThat(bffTrace.tokenRequests).as("the BFF page never does").isEmpty();
            assertThat(spa.getByTestId("mode-switch").getAttribute("href")).contains("bff.uagp.localhost");
            assertThat(bff.getByTestId("mode-switch").getAttribute("href")).contains("app-a.uagp.localhost");
            assertThat(Gateway.userId("alice")).isNotBlank();
        }
    }
}
