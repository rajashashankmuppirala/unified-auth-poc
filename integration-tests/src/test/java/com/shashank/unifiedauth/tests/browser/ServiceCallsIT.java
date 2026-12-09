package com.shashank.unifiedauth.tests.browser;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static org.assertj.core.api.Assertions.assertThat;

import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.Locator;
import com.microsoft.playwright.Page;
import com.shashank.unifiedauth.tests.browser.support.Browsers;
import com.shashank.unifiedauth.tests.browser.support.Pages;
import com.shashank.unifiedauth.tests.browser.support.Pages.Trace;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T147: the delegated and machine demonstrations in the browser. The panels show WHO acted, never a token. */
@Tag("browser")
class ServiceCallsIT {

    private static String unique() { return "svc-" + Long.toString(System.nanoTime(), 36); }

    private static Page projects(BrowserContext ctx, Trace[] t, String user, String passwordEnv) {
        Page page = ctx.newPage();
        t[0] = Trace.attach(page);
        Pages.signInLocal(page, t[0], Pages.APP_A, user, env(passwordEnv));
        page.click("[data-testid=nav-projects]");
        Pages.awaitSelector(page, "[data-testid=projects]");
        return page;
    }

    private static Locator row(Page page, String name) { return page.locator("tr[data-testid^='project-']").filter(new Locator.FilterOptions().setHasText(name)); }

    @Test
    void aPersonGeneratesAndListsAReportThroughServiceAAndSeesWhoActed() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Trace[] t = new Trace[1];
            Page page = projects(ctx, t, "alice", "USER_ALICE_PASSWORD");
            String name = unique();
            page.fill("[data-testid=project-name]", name);
            page.click("[data-testid=project-save]");
            Pages.awaitSelector(page, "[data-testid=notice] >> text=Project created");
            row(page, name).first().waitFor();
            String id = row(page, name).getAttribute("data-testid").substring("project-".length());

            page.click("[data-testid='generate-" + id + "']");
            Pages.awaitSelector(page, "[data-testid=result-panel]");
            Pages.awaitSelector(page, "[data-testid=panel-reports] >> text=service-a");
            assertThat(page.innerText("[data-testid=panel-actor]")).contains("service-a").contains("on your behalf");
            assertThat(page.innerText("[data-testid=panel-subject]")).isNotBlank().doesNotContain("nobody");
            assertThat(page.innerText("[data-testid=panel-reports]")).contains("you").contains("service-a");

            page.click("[data-testid='reports-" + id + "']");
            Pages.awaitSelector(page, "[data-testid=panel-reports] >> text=Report for " + name);
            assertThat(Pages.jwtsIn(page.innerText("body"))).as("no token is ever displayed").isEmpty();
            assertThat(trace(t).apiRequests).allMatch(c -> c.url().startsWith(Pages.APP_A + "/api/"));
            assertThat(trace(t).apiRequests.stream().map(c -> c.url()).filter(u -> u.contains("service-b") || u.contains("9443")).toList()).as("the browser never talks to a service or the exchange endpoint (offending URLs)").isEmpty();
        }
    }

    @Test
    void anAdministratorRunsTheMachineCallAndThePanelSaysNoPersonWasInvolved() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Trace[] t = new Trace[1];
            Page page = projects(ctx, t, "carol", "USER_CAROL_PASSWORD");
            Pages.awaitSelector(page, "[data-testid=rebuild-reports]");
            page.click("[data-testid=rebuild-reports]");
            Pages.awaitSelector(page, "[data-testid=panel-actor] >> text=machine");
            assertThat(page.innerText("[data-testid=panel-actor]")).contains("service-a").contains("as itself");
            assertThat(page.innerText("[data-testid=panel-subject]")).contains("nobody");
            assertThat(page.innerText("[data-testid=panel-note]")).containsPattern("\\d+ reports rebuilt");
            assertThat(page.innerText("body")).doesNotContain("carol-the-person-id");
        }
    }

    @Test
    void peopleWithoutThePermissionAreNotOfferedTheActions() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Trace[] t = new Trace[1];
            Page alice = projects(ctx, t, "alice", "USER_ALICE_PASSWORD");
            assertThat(alice.isVisible("[data-testid=rebuild-reports]")).as("a user is not offered the machine call").isFalse();
        }
        try (BrowserContext ctx = Browsers.newContext()) {
            Trace[] t = new Trace[1];
            Page victor = projects(ctx, t, "victor", "USER_VICTOR_PASSWORD");
            assertThat(victor.locator("[data-testid^='generate-']").count()).as("a viewer cannot generate").isZero();
            assertThat(victor.isVisible("[data-testid=rebuild-reports]")).isFalse();
        }
    }

    private static Trace trace(Trace[] t) { return t[0]; }
}
