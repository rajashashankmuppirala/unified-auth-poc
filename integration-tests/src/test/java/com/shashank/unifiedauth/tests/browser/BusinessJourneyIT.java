package com.shashank.unifiedauth.tests.browser;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static org.assertj.core.api.Assertions.assertThat;

import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.Locator;
import com.microsoft.playwright.Page;
import com.shashank.unifiedauth.tests.browser.support.Browsers;
import com.shashank.unifiedauth.tests.browser.support.Pages;
import com.shashank.unifiedauth.tests.browser.support.Pages.SignIn;
import com.shashank.unifiedauth.tests.browser.support.Pages.Trace;
import com.shashank.unifiedauth.tests.support.Gateway;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T130: authorized operations succeed in the browser, unauthorized ones are refused with a clear message, and the roles see different screens. */
@Tag("browser")
class BusinessJourneyIT {

    static final Gateway GW = new Gateway();

    private static String unique(String base) { return base + "-" + Long.toString(System.nanoTime(), 36); }

    private static SignIn signInToProjects(Page page, Trace trace, String user, String passwordEnv) {
        SignIn s = Pages.signInLocal(page, trace, Pages.APP_A, user, env(passwordEnv));
        page.click("[data-testid=nav-projects]");
        Pages.awaitSelector(page, "[data-testid=projects]");
        return s;
    }

    private static Locator row(Page page, String name) { return page.locator("tr[data-testid^='project-']").filter(new Locator.FilterOptions().setHasText(name)); }

    /** the list reloads after a change: wait for the row instead of counting at once */
    private static Locator awaitRow(Page page, String name) {
        Locator r = row(page, name);
        r.first().waitFor();
        return r;
    }

    private static void createProject(Page page, String name, String visibility) {
        page.fill("[data-testid=project-name]", name);
        page.fill("[data-testid=project-description]", "created by the browser suite");
        page.selectOption("[data-testid=project-visibility]", visibility);
        page.click("[data-testid=project-save]");
        Pages.awaitSelector(page, "[data-testid=notice] >> text=Project created");
        awaitRow(page, name);
    }

    @Test
    void aUserCreatesAndUpdatesTheirOwnProjectAndNeverSeesAdministration() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            signInToProjects(page, trace, "alice", "USER_ALICE_PASSWORD");
            String name = unique("alice-project");
            createProject(page, name, "PUBLISHED");
            assertThat(row(page, name).count()).isEqualTo(1);
            assertThat(row(page, name).innerText()).contains("PUBLISHED", "ACTIVE", "you");

            row(page, name).locator("[data-testid^='edit-']").click();
            String renamed = name + "-v2";
            page.fill("[data-testid=project-name]", renamed);
            page.click("[data-testid=project-save]");
            Pages.awaitSelector(page, "[data-testid=notice] >> text=Project updated");
            awaitRow(page, renamed);
            assertThat(row(page, renamed).count()).isEqualTo(1);
            assertThat(row(page, name).count()).as("renamed in place, not duplicated").isEqualTo(1);
            assertThat(page.locator("[data-testid^='archive-']").count()).as("an ordinary user is never offered administration").isZero();
            assertThat(trace.apiRequests).allMatch(c -> c.url().startsWith(Pages.APP_A + "/api/"));
            assertThat(trace.apiRequests).allMatch(c -> c.requestHeaders().getOrDefault("authorization", "").startsWith("Bearer "));
        }
    }

    @Test
    void privateWorkIsNotVisibleToOthersAndPublishedWorkIsReadOnlyForThem() {
        String privateName = unique("bob-private"), publishedName = unique("bob-published");
        try (BrowserContext bob = Browsers.newContext()) {
            Page page = bob.newPage();
            signInToProjects(page, Trace.attach(page), "bob", "USER_BOB_PASSWORD");
            createProject(page, privateName, "PRIVATE");
            createProject(page, publishedName, "PUBLISHED");
        }
        try (BrowserContext alice = Browsers.newContext()) {
            Page page = alice.newPage();
            signInToProjects(page, Trace.attach(page), "alice", "USER_ALICE_PASSWORD");
            Locator published = awaitRow(page, publishedName);
            assertThat(row(page, privateName).count()).as("someone else's private project is invisible").isZero();
            assertThat(published.count()).isEqualTo(1);
            assertThat(published.innerText()).contains("someone else");
            assertThat(published.locator("[data-testid^='edit-']").count()).as("no edit control on a project that is not hers").isZero();
        }
    }

    @Test
    void aViewerSeesTheDataButCannotChangeIt() throws Exception {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            SignIn s = signInToProjects(page, Trace.attach(page), "victor", "USER_VICTOR_PASSWORD");
            assertThat(page.isVisible("[data-testid=read-only]")).isTrue();
            assertThat(page.isVisible("[data-testid=project-form]")).isFalse();
            assertThat(page.locator("[data-testid^='edit-']").count()).isZero();
            assertThat(GW.post("/api/projects", s.accessToken(), "{\"name\":\"viewer-write\",\"visibility\":\"PRIVATE\"}").status()).as("and the server refuses it regardless of the screen").isEqualTo(403);
        }
    }

    @Test
    void anAdministratorArchivesAProjectAndNobodyElseCan() throws Exception {
        String name = unique("to-archive");
        String aliceToken;
        try (BrowserContext alice = Browsers.newContext()) {
            Page page = alice.newPage();
            aliceToken = signInToProjects(page, Trace.attach(page), "alice", "USER_ALICE_PASSWORD").accessToken();
            createProject(page, name, "PUBLISHED");
        }
        try (BrowserContext carol = Browsers.newContext()) {
            Page page = carol.newPage();
            signInToProjects(page, Trace.attach(page), "carol", "USER_CAROL_PASSWORD");
            Locator r = awaitRow(page, name);
            assertThat(r.count()).isEqualTo(1);
            r.locator("[data-testid^='archive-']").click();
            Pages.awaitSelector(page, "[data-testid=notice] >> text=Project archived");
            row(page, name).filter(new Locator.FilterOptions().setHasText("ARCHIVED")).first().waitFor();       // the notice comes first; the list reloads a moment later
            assertThat(row(page, name).innerText()).contains("ARCHIVED");
            assertThat(row(page, name).locator("[data-testid^='archive-']").count()).isZero();
        }
        var list = GW.get("/api/projects", aliceToken);
        assertThat(list.body()).contains(name);
        String projectId = java.util.regex.Pattern.compile("\"id\":\"([^\"]+)\"[^}]*?\"name\":\"" + java.util.regex.Pattern.quote(name) + "\"").matcher(list.body()).results().map(m -> m.group(1)).findFirst()
                .orElseThrow(() -> new AssertionError("could not find the project id in the list"));
        assertThat(GW.post("/api/admin/projects/" + projectId + "/archive", aliceToken, "{}").status()).as("alice is not an administrator").isEqualTo(403);
    }

    @Test
    void aStaleEditIsRefusedWithAnExplanationAndNothingIsLost() throws Exception {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            SignIn s = signInToProjects(page, Trace.attach(page), "alice", "USER_ALICE_PASSWORD");
            String name = unique("stale");
            createProject(page, name, "PRIVATE");
            String testId = row(page, name).getAttribute("data-testid");
            String id = testId.substring("project-".length());
            row(page, name).locator("[data-testid^='edit-']").click();                    // the form now holds version 1
            var current = GW.get("/api/projects/" + id, s.accessToken());
            long version = ((Number) current.json().get("version")).longValue();
            assertThat(GW.call("PUT", "/api/projects/" + id, s.accessToken(), "{\"name\":\"" + name + "-other\",\"visibility\":\"PRIVATE\",\"version\":" + version + "}").status()).isEqualTo(200);
            page.fill("[data-testid=project-name]", name + "-mine");
            page.click("[data-testid=project-save]");
            Pages.awaitSelector(page, "[data-testid=notice] >> text=Conflict");
            assertThat(page.innerText("[data-testid=notice]")).doesNotContain("Exception").doesNotContain("eyJ");
        }
    }

    @Test
    void reportsAreGeneratedInTheSecondApplicationByThoseAllowedToAndOnlyListedForThoseWhoAreNot() {
        String title = unique("report");
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Pages.signInLocal(page, Trace.attach(page), Pages.APP_B, "alice", env("USER_ALICE_PASSWORD"));
            page.click("[data-testid=nav-reports]");
            Pages.awaitSelector(page, "[data-testid=reports]");
            page.fill("[data-testid=report-title]", title);
            page.click("[data-testid=report-generate]");
            Pages.awaitSelector(page, "[data-testid=notice] >> text=Report generated");
            Pages.awaitSelector(page, "[data-testid=report-table] >> text=" + title);
            assertThat(page.innerText("[data-testid=report-table]")).contains(title);
        }
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Pages.signInLocal(page, Trace.attach(page), Pages.APP_B, "victor", env("USER_VICTOR_PASSWORD"));
            page.click("[data-testid=nav-reports]");
            Pages.awaitSelector(page, "[data-testid=reports]");
            assertThat(page.isVisible("[data-testid=report-form]")).isFalse();
            assertThat(page.isVisible("[data-testid=read-only]")).isTrue();
        }
    }
}
