package com.shashank.unifiedauth.tests.browser;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.APP_A_REDIRECT;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.challenge;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.query;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.verifier;
import static org.assertj.core.api.Assertions.assertThat;

import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.Page;
import com.shashank.unifiedauth.tests.browser.support.Browsers;
import com.shashank.unifiedauth.tests.browser.support.Pages;
import com.shashank.unifiedauth.tests.browser.support.Pages.Trace;
import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import java.util.List;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T128: one sign-in serves both applications, each with its own client, its own token and its own narrower permissions. */
@Tag("browser")
class CrossApplicationSsoIT {

    static final String APP_B_REDIRECT = Pages.APP_B + "/callback";
    static final Gateway GW = new Gateway();

    @Test
    void theSecondApplicationUsesTheExistingSessionWithoutAnyPrompt() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page a = ctx.newPage();
            var signInA = Pages.signInLocal(a, Trace.attach(a), Pages.APP_A, "alice", env("USER_ALICE_PASSWORD"));
            assertThat(Pages.hasCentralSession(ctx)).isTrue();

            Page b = ctx.newPage();
            Trace traceB = Trace.attach(b);
            var signInB = Pages.signInWithExistingSession(b, traceB, Pages.APP_B);

            assertThat(traceB.signInPageVisits).as("Application B never showed the sign-in page: the central session was used").isEmpty();
            assertThat(b.isVisible("#password")).isFalse();
            assertThat(Pages.query(signInB.authorizeUrl())).containsEntry("client_id", "spa-app-b").containsEntry("code_challenge_method", "S256");
            assertThat(Pages.form(signInB.tokenRequest().postData())).containsEntry("client_id", "spa-app-b").doesNotContainKey("client_secret");

            var claimsA = Pages.payload(signInA.accessToken());
            var claimsB = Pages.payload(signInB.accessToken());
            assertThat(claimsB.get("sub")).as("the same person").isEqualTo(claimsA.get("sub"));
            assertThat(signInB.accessToken()).as("a different token for a different application").isNotEqualTo(signInA.accessToken());
            assertThat(String.valueOf(claimsA.get("scope"))).contains("project:read", "project:write");
            assertThat(String.valueOf(claimsB.get("scope"))).contains("report:read", "report:generate").doesNotContain("project:");

            assertThat(b.innerText("[data-testid=status-roles]")).isEqualTo("USER");
            assertThat(b.innerText("[data-testid=status-scopes]")).doesNotContain("project:read");
            assertThat(a.innerText("[data-testid=status-scopes]")).contains("project:read");
        }
    }

    @Test
    void aTokenFromOneApplicationCannotDoWhatOnlyTheOtherApplicationMayDo() throws Exception {
        String tokenA, tokenB;
        try (BrowserContext ctx = Browsers.newContext()) {
            Page a = ctx.newPage();
            tokenA = Pages.signInLocal(a, Trace.attach(a), Pages.APP_A, "alice", env("USER_ALICE_PASSWORD")).accessToken();
            Page b = ctx.newPage();
            tokenB = Pages.signInWithExistingSession(b, Trace.attach(b), Pages.APP_B).accessToken();
        }
        assertThat(GW.get("/api/projects", tokenA).status()).as("A's token reaches projects").isEqualTo(200);
        assertThat(GW.get("/api/reports", tokenA).status()).isEqualTo(200);
        assertThat(GW.get("/api/projects", tokenB).status()).as("B's token has no project permission even though alice does").isEqualTo(403);
        assertThat(GW.get("/api/reports", tokenB).status()).as("B's token reaches reports").isEqualTo(200);
        assertThat(GW.post("/api/projects", tokenB, "{\"name\":\"x\",\"visibility\":\"PRIVATE\"}").status()).isEqualTo(403);
    }

    @Test
    void anAdministratorOnlyGetsReportAdministrationThroughTheApplicationRegisteredForIt() throws Exception {
        OAuthTestClient c = new OAuthTestClient();
        String v = verifier();
        String refused = c.signInAndAuthorize("carol", env("USER_CAROL_PASSWORD"), "spa-app-a", APP_A_REDIRECT, "openid report:admin", challenge(v), "S256");
        assertThat(query(refused)).as("Application A is not registered for report administration").containsEntry("error", "invalid_scope");

        String v2 = verifier();
        String code = query(new OAuthTestClient().signInAndAuthorize("carol", env("USER_CAROL_PASSWORD"), "spa-app-b", APP_B_REDIRECT, "openid report:admin report:read", challenge(v2), "S256")).get("code");
        var res = new OAuthTestClient().redeem("spa-app-b", APP_B_REDIRECT, code, v2);
        assertThat(res.status()).isEqualTo(200);
        String adminViaB = (String) res.json().get("access_token");
        int status = GW.post("/api/admin/reports/rpt-does-not-exist/purge", adminViaB, "{}").status();
        assertThat(status).as("authorized (the report simply does not exist)").isEqualTo(404);
        String carolViaA = Gateway.userToken("carol", "USER_CAROL_PASSWORD", "openid report:read project:admin");
        assertThat(GW.post("/api/admin/reports/rpt-does-not-exist/purge", carolViaA, "{}").status()).as("the same administrator through A").isEqualTo(403);
    }

    @Test
    void withoutTheCentralSessionTheSecondApplicationAsksForCredentials() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page a = ctx.newPage();
            Pages.signInLocal(a, Trace.attach(a), Pages.APP_A, "alice", env("USER_ALICE_PASSWORD"));
            Pages.dropCentralSession(ctx);
            assertThat(Pages.hasCentralSession(ctx)).isFalse();
            Page b = ctx.newPage();
            Trace traceB = Trace.attach(b);
            b.navigate(Pages.APP_B + "/");
            Pages.awaitSelector(b, "[data-testid=login]");
            b.click("[data-testid=signin-local]");
            Pages.awaitSelector(b, "#username");
            assertThat(traceB.signInPageVisits).as("the sign-in page was shown").isNotEmpty();
            assertThat(traceB.tokenRequests).isEmpty();
            assertThat(b.isVisible("[data-testid=status]")).isFalse();
        }
    }

    @Test
    void aFederatedSignInServesBothApplicationsToo() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page a = ctx.newPage();
            Pages.signInFederated(a, Trace.attach(a), Pages.APP_A, "erin", env("KC_USER_ERIN_PASSWORD"));
            Page b = ctx.newPage();
            Trace traceB = Trace.attach(b);
            Pages.signInWithExistingSession(b, traceB, Pages.APP_B);
            assertThat(traceB.signInPageVisits).isEmpty();
            assertThat(b.innerText("[data-testid=status-roles]")).isEqualTo("VIEWER");
            assertThat(List.of(b.url())).allMatch(u -> u.startsWith(Pages.APP_B));
        }
    }
}
