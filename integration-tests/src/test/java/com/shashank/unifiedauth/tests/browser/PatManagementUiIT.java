package com.shashank.unifiedauth.tests.browser;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static org.assertj.core.api.Assertions.assertThat;

import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.Page;
import com.shashank.unifiedauth.tests.browser.support.Browsers;
import com.shashank.unifiedauth.tests.browser.support.Pages;
import com.shashank.unifiedauth.tests.browser.support.Pages.Trace;
import com.shashank.unifiedauth.tests.support.Gateway;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T129: a person creates, sees once, lists and revokes a personal access token in the browser, and the token works and stops working at the Gateway. */
@Tag("browser")
class PatManagementUiIT {

    static final Gateway GW = new Gateway();
    static final java.util.regex.Pattern PAT = java.util.regex.Pattern.compile("^pat_[0-9a-f]{16}_[A-Za-z0-9_-]{43}$");

    private static String unique() { return "ui-" + Long.toString(System.nanoTime(), 36); }

    private static Page signedInAtPats(BrowserContext ctx, Trace[] holder) {
        Page page = ctx.newPage();
        holder[0] = Trace.attach(page);
        Pages.signInLocal(page, holder[0], Pages.APP_A, "alice", env("USER_ALICE_PASSWORD"));
        page.click("[data-testid=nav-pats]");
        Pages.awaitSelector(page, "[data-testid=pats]");
        return page;
    }

    private static String create(Page page, String name, String... scopes) {
        page.fill("[data-testid=pat-name]", name);
        for (String s : scopes) page.check("[data-testid='pat-scope-" + s + "']");
        page.click("[data-testid=pat-create]");
        Pages.awaitSelector(page, "[data-testid=pat-once]");
        return page.innerText("[data-testid=pat-value]").trim();
    }

    @Test
    void createShowOnceListAndRevoke() throws Exception {
        try (BrowserContext ctx = Browsers.newContext()) {
            Trace[] t = new Trace[1];
            Page page = signedInAtPats(ctx, t);
            String name = unique();

            assertThat(page.locator("[data-testid='pat-scope-pat:manage']").count()).as("a token can never carry pat:manage").isZero();
            assertThat(page.locator("[data-testid='pat-scope-identity:admin']").count()).isZero();
            assertThat(page.isDisabled("[data-testid=pat-create]")).as("no permission chosen, no token").isTrue();

            String value = create(page, name, "project:read");
            assertThat(value).matches(PAT);
            assertThat(page.innerText("[data-testid=pat-once]")).contains("will not be shown again");

            String row = page.innerText("[data-testid='pat-row-" + name + "']");
            assertThat(row).contains(name, "project:read", "ACTIVE").doesNotContain(value);
            assertThat(row).as("the reference is the non-secret lookup part").contains(value.substring(4, 20));
            assertThat(page.innerText("[data-testid=pat-table]")).doesNotContain(value.substring(21));

            assertThat(GW.get("/api/projects", value).status()).as("the new token works at the Gateway").isEqualTo(200);
            assertThat(GW.post("/api/projects", value, "{\"name\":\"nope\",\"visibility\":\"PRIVATE\"}").status()).as("only the permissions it was given").isEqualTo(403);

            page.click("[data-testid=pat-done]");
            page.locator("[data-testid=pat-once]").waitFor(new com.microsoft.playwright.Locator.WaitForOptions().setState(com.microsoft.playwright.options.WaitForSelectorState.DETACHED));
            assertThat(page.locator("[data-testid=pat-value]").count()).as("the value is gone after confirmation").isZero();
            page.reload();
            Pages.awaitSelector(page, "[data-testid=pats]");
            assertThat(page.content()).as("not recoverable after a reload either").doesNotContain(value.substring(21));
            assertThat(page.innerText("[data-testid='pat-row-" + name + "']")).contains("ACTIVE");

            page.click("[data-testid='pat-revoke-" + name + "']");
            page.waitForSelector("[data-testid='pat-row-" + name + "'] >> text=REVOKED");
            assertThat(page.locator("[data-testid='pat-revoke-" + name + "']").count()).isZero();
            assertThat(GW.get("/api/projects", value).status()).as("a revoked token is refused at once").isEqualTo(401);
        }
    }

    @Test
    void theValueDoesNotSurviveLeavingThePage() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Trace[] t = new Trace[1];
            Page page = signedInAtPats(ctx, t);
            String name = unique();
            String value = create(page, name, "project:read", "report:read");
            page.click("[data-testid=nav-projects]");
            Pages.awaitSelector(page, "[data-testid=projects]");
            page.click("[data-testid=nav-pats]");
            Pages.awaitSelector(page, "[data-testid=pats]");
            assertThat(page.locator("[data-testid=pat-value]").count()).isZero();
            assertThat(page.innerText("body")).doesNotContain(value.substring(21));
            assertThat(Pages.storageDump(page)).as("never kept in browser storage").doesNotContain(value.substring(21));
            assertThat(page.innerText("[data-testid='pat-row-" + name + "']")).contains("project:read", "report:read");
            page.click("[data-testid='pat-revoke-" + name + "']");
            page.waitForSelector("[data-testid='pat-row-" + name + "'] >> text=REVOKED");
        }
    }

    @Test
    void aReadOnlyUserCannotChooseWritePermissionsForAToken() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            Pages.signInLocal(page, trace, Pages.APP_A, "victor", env("USER_VICTOR_PASSWORD"));
            page.click("[data-testid=nav-pats]");
            Pages.awaitSelector(page, "[data-testid=pats]");
            assertThat(page.locator("[data-testid='pat-scope-project:read']").count()).isEqualTo(1);
            assertThat(page.locator("[data-testid='pat-scope-project:write']").count()).as("a viewer cannot delegate what the viewer does not have").isZero();
            assertThat(page.locator("[data-testid='pat-scope-report:generate']").count()).isZero();
        }
    }
}
