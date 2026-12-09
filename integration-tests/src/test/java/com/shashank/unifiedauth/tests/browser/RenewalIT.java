package com.shashank.unifiedauth.tests.browser;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static org.assertj.core.api.Assertions.assertThat;

import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.Page;
import com.shashank.unifiedauth.tests.browser.support.Browsers;
import com.shashank.unifiedauth.tests.browser.support.Pages;
import com.shashank.unifiedauth.tests.browser.support.Pages.Trace;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T132: there is no refresh token and no hidden frame. Renewal is a full-page authorization request with PKCE, silent while the central session lasts. */
@Tag("browser")
class RenewalIT {

    @Test
    void aReloadLosesTheMemoryTokenAndRenewsItByAFullPageRequestWithoutAPrompt() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            var first = Pages.signInLocal(page, trace, Pages.APP_A, "alice", env("USER_ALICE_PASSWORD"));
            int promptsBefore = trace.signInPageVisits.size();
            int authorizeBefore = trace.authorizeUrls.size();

            var token = Pages.during(page, trace, Pages::isTokenCall, page::reload);
            Pages.awaitSelector(page, "[data-testid=status]");

            assertThat(trace.signInPageVisits.size()).as("no sign-in page during renewal").isEqualTo(promptsBefore);
            assertThat(trace.authorizeUrls.size()).as("one new full-page authorization request").isEqualTo(authorizeBefore + 1);
            Map<String, String> authorize = Pages.query(trace.authorizeUrls.get(trace.authorizeUrls.size() - 1));
            assertThat(authorize).containsEntry("code_challenge_method", "S256");
            assertThat(authorize.get("code_challenge")).as("a new PKCE pair for every request").isNotEqualTo(Pages.query(first.authorizeUrl()).get("code_challenge"));
            assertThat(authorize.get("state")).isNotEqualTo(Pages.query(first.authorizeUrl()).get("state"));
            for (var call : trace.tokenRequests) assertThat(Pages.form(call.postData())).containsEntry("grant_type", "authorization_code").doesNotContainKeys("refresh_token", "client_secret");
            assertThat(token.text()).doesNotContain("refresh_token");
            assertThat(page.frames()).as("no hidden frame was ever used").hasSize(1);
        }
    }

    @Test
    void whenTheCentralSessionHasEndedARenewalAsksForCredentials() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            Pages.signInLocal(page, trace, Pages.APP_A, "alice", env("USER_ALICE_PASSWORD"));
            Pages.dropCentralSession(ctx);
            page.reload();
            Pages.awaitSelector(page, "#username");
            assertThat(page.url()).startsWith(Pages.AUTH + "/login");
            assertThat(page.isVisible("[data-testid=status]")).isFalse();
        }
    }

    @Test
    void aTokenTheGatewayRefusesStartsOneRenewalAndTheUserLandsBackWhereTheyWere() throws Exception {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            var first = Pages.signInLocal(page, trace, Pages.APP_A, "alice", env("USER_ALICE_PASSWORD"));
            page.click("[data-testid=nav-projects]");
            Pages.awaitSelector(page, "[data-testid=projects]");
            int tokensBefore = trace.tokenRequests.size();

            // the token stops being valid on the server (revoked, as it would be after expiry): the browser does not know yet
            var revoke = new OAuthTestClient().post("/oauth2/revoke", Map.of("client_id", "spa-app-a", "token", first.accessToken(), "token_type_hint", "access_token"));
            assertThat(revoke.status()).isEqualTo(200);

            var renewed = Pages.during(page, trace, Pages::isTokenCall, () -> page.click("[data-testid=reload-projects]"));
            assertThat(renewed.status()).isEqualTo(200);
            Pages.awaitSelector(page, "[data-testid=projects]");
            Pages.awaitSelector(page, "[data-testid=project-table]");
            assertThat(page.url()).as("returned to the page the user was on").startsWith(Pages.APP_A + "/projects");
            assertThat(trace.tokenRequests.size()).as("exactly one renewal").isEqualTo(tokensBefore + 1);
            assertThat(trace.signInPageVisits.size()).as("and no prompt").isEqualTo(1);       // only the first sign-in
            assertThat(page.locator("[data-testid=notice]").count()).as("no error was shown to the user").isZero();
        }
    }
}
