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

/** T131: each logout level does exactly what the logout and revocation matrix (FR-062) says, and nothing more. */
@Tag("browser")
class LogoutIT {

    static final Gateway GW = new Gateway();

    private static String createPat(String bearer) throws Exception {
        var r = GW.post("/api/pats", bearer, "{\"name\":\"logout-" + Long.toString(System.nanoTime(), 36) + "\",\"scopes\":[\"project:read\"]}");
        assertThat(r.status()).as(r.body()).isEqualTo(201);
        return (String) r.json().get("token");
    }

    @Test
    void applicationLogoutRevokesOnlyThatApplicationsTokenAndKeepsTheRest() throws Exception {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page a = ctx.newPage();
            Trace traceA = Trace.attach(a);
            String tokenA = Pages.signInLocal(a, traceA, Pages.APP_A, "alice", env("USER_ALICE_PASSWORD")).accessToken();
            Page b = ctx.newPage();
            String tokenB = Pages.signInWithExistingSession(b, Trace.attach(b), Pages.APP_B).accessToken();
            String pat = createPat(tokenA);
            assertThat(GW.get("/api/projects", tokenA).status()).isEqualTo(200);

            a.click("[data-testid=logout-app]");
            Pages.awaitSelector(a, "[data-testid=login]");

            assertThat(traceA.revokeRequests).as("the application asked for its own token to be revoked").hasSize(1);
            var form = Pages.form(traceA.revokeRequests.get(0).postData());
            assertThat(form).containsEntry("client_id", "spa-app-a").containsEntry("token", tokenA).doesNotContainKey("client_secret");
            assertThat(GW.get("/api/projects", tokenA).status()).as("the revoked token is refused at once").isEqualTo(401);
            assertThat(GW.get("/api/reports", tokenB).status()).as("the other application's token is untouched").isEqualTo(200);
            assertThat(GW.get("/api/projects", pat).status()).as("PATs are untouched").isEqualTo(200);
            assertThat(Pages.hasCentralSession(ctx)).as("the central session is untouched").isTrue();
            assertThat(Pages.storageDump(a)).doesNotContain(tokenA);
            assertThat(a.isVisible("[data-testid=status]")).isFalse();

            Trace again = Trace.attach(a);
            Pages.signInWithExistingSession(a, again, Pages.APP_A);
            assertThat(again.signInPageVisits).as("signing in again needs no credentials while the central session lasts").isEmpty();
        }
    }

    @Test
    void centralLogoutEndsTheSessionButRevokesNothing() throws Exception {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page a = ctx.newPage();
            Trace traceA = Trace.attach(a);
            String tokenA = Pages.signInLocal(a, traceA, Pages.APP_A, "alice", env("USER_ALICE_PASSWORD")).accessToken();
            Page b = ctx.newPage();
            String tokenB = Pages.signInWithExistingSession(b, Trace.attach(b), Pages.APP_B).accessToken();
            String pat = createPat(tokenA);

            a.click("[data-testid=logout-central]");
            a.waitForURL(u -> u.startsWith(Pages.APP_A + "/"));
            Pages.awaitSelector(a, "[data-testid=login]");

            assertThat(traceA.revokeRequests).as("central logout revokes nothing").isEmpty();
            assertThat(traceA.responses.stream().anyMatch(r -> r.url().startsWith(Pages.AUTH + "/connect/logout"))).as("the end-session endpoint was used").isTrue();
            assertThat(GW.get("/api/projects", tokenA).status()).as("issued tokens stay valid until they expire (at most 5 minutes)").isEqualTo(200);
            assertThat(GW.get("/api/reports", tokenB).status()).isEqualTo(200);
            assertThat(GW.get("/api/projects", pat).status()).as("PATs are untouched").isEqualTo(200);
            assertThat(Pages.storageDump(a)).doesNotContain(tokenA);

            // the session really ended: the other application now has to ask for credentials
            Page fresh = ctx.newPage();                    // a new tab has no token in memory: it must ask the Authorization Server
            Trace traceB = Trace.attach(fresh);
            fresh.navigate(Pages.APP_B + "/");
            Pages.awaitSelector(fresh, "[data-testid=login]");
            fresh.click("[data-testid=signin-local]");
            Pages.awaitSelector(fresh, "#username");
            assertThat(traceB.signInPageVisits).isNotEmpty();
        }
    }

    @Test
    void fullLogoutOfAFederatedSignInAlsoEndsTheUpstreamSession() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page a = ctx.newPage();
            Trace trace = Trace.attach(a);
            Pages.signInFederated(a, trace, Pages.APP_A, "erin", env("KC_USER_ERIN_PASSWORD"));
            a.click("[data-testid=logout-central]");
            a.waitForURL(u -> u.startsWith(Pages.APP_A + "/"));
            Pages.awaitSelector(a, "[data-testid=login]");
            assertThat(trace.responses.stream().anyMatch(r -> r.url().contains("idp.uagp.localhost") && r.url().contains("/logout"))).as("the upstream end-session endpoint was called").isTrue();
            assertThat(trace.responses.stream().anyMatch(r -> r.url().startsWith(Pages.AUTH + "/logout/complete"))).as("and it returned through the completion point").isTrue();

            // had the upstream session survived, the provider would sign the user in silently; it must ask again
            a.click("[data-testid=signin-federated]");
            a.waitForURL(u -> u.contains("idp.uagp.localhost"));
            Pages.awaitSelector(a, "#username");
            assertThat(a.isVisible("#password")).isTrue();
        }
    }

    @Test
    void aLocalCentralLogoutDoesNotTouchTheUpstreamProvider() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page a = ctx.newPage();
            Trace trace = Trace.attach(a);
            Pages.signInLocal(a, trace, Pages.APP_A, "alice", env("USER_ALICE_PASSWORD"));
            a.click("[data-testid=logout-central]");
            Pages.awaitSelector(a, "[data-testid=login]");
            assertThat(trace.responses.stream().noneMatch(r -> r.url().contains("idp.uagp.localhost"))).isTrue();
        }
    }

    @Test
    void theCompletionPointCannotBeUsedAsAnOpenRedirect() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            page.navigate(Pages.AUTH + "/logout/complete?next=https://evil.example/");
            assertThat(page.url()).startsWith(Pages.AUTH + "/login");
        }
    }
}
