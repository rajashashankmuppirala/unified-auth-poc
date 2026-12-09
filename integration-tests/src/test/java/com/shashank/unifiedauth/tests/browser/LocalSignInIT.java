package com.shashank.unifiedauth.tests.browser;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.challenge;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static org.assertj.core.api.Assertions.assertThat;

import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.Page;
import com.shashank.unifiedauth.tests.browser.support.Browsers;
import com.shashank.unifiedauth.tests.browser.support.Pages;
import com.shashank.unifiedauth.tests.browser.support.Pages.Trace;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T126: a real browser signs in to Application A with a local account, using Authorization Code with PKCE and no client secret. */
@Tag("browser")
class LocalSignInIT {

    @Test
    void localSignInSucceedsAndTheStatusPageShowsTheIdentityAndPermissions() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            var signIn = Pages.signInLocal(page, trace, Pages.APP_A, "alice", env("USER_ALICE_PASSWORD"));
            assertThat(page.url()).as("back at the application, the code is not left in the address bar").startsWith(Pages.APP_A + "/").doesNotContain("code=");
            assertThat(page.innerText("[data-testid=status-name]")).isNotBlank();
            assertThat(page.innerText("[data-testid=status-roles]")).isEqualTo("USER");
            String scopes = page.innerText("[data-testid=status-scopes]");
            assertThat(scopes).contains("project:read", "project:write", "pat:manage").doesNotContain("project:admin", "identity:admin");
            Map<String, Object> claims = Pages.payload(signIn.accessToken());
            assertThat(claims.get("aud")).isIn("gateway-api", List.of("gateway-api"));
            assertThat(claims.get("token_use")).isEqualTo("external");
            assertThat(page.isVisible("[data-testid=identity-chip]")).isTrue();
            assertThat(page.isVisible("[data-testid=logout-app]")).isTrue();
        }
    }

    @Test
    void theAuthorizationAndTokenRequestsUsePkceCorrectlyWithNoClientSecret() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            var signIn = Pages.signInLocal(page, trace, Pages.APP_A, "alice", env("USER_ALICE_PASSWORD"));

            Map<String, String> authorize = Pages.query(signIn.authorizeUrl());
            assertThat(authorize).containsEntry("response_type", "code").containsEntry("client_id", "spa-app-a")
                    .containsEntry("redirect_uri", Pages.APP_A + "/callback").containsEntry("code_challenge_method", "S256");
            assertThat(authorize.get("code_challenge")).hasSize(43);
            assertThat(authorize.get("state")).isNotBlank();
            assertThat(authorize.get("nonce")).as("the nonce the library will validate in the ID token").isNotBlank();
            assertThat(Pages.payload(signIn.idToken()).get("nonce")).as("the Authorization Server echoes exactly the nonce it was sent").isEqualTo(authorize.get("nonce"));
            assertThat(authorize.get("scope")).contains("openid");
            assertThat(authorize).doesNotContainKeys("client_secret", "refresh_token");

            Map<String, String> token = Pages.form(signIn.tokenRequest().postData());
            assertThat(token).containsEntry("grant_type", "authorization_code").containsEntry("client_id", "spa-app-a").containsEntry("redirect_uri", Pages.APP_A + "/callback");
            assertThat(challenge(token.get("code_verifier"))).as("the verifier sent to the token endpoint matches the challenge sent earlier").isEqualTo(authorize.get("code_challenge"));
            assertThat(token).doesNotContainKey("client_secret");
            assertThat(signIn.tokenRequest().requestHeaders()).as("a public client sends no credentials header").doesNotContainKey("authorization");

            assertThat(signIn.tokenResponse()).containsEntry("token_type", "Bearer").doesNotContainKey("refresh_token");
            assertThat(((Number) signIn.tokenResponse().get("expires_in")).intValue()).isLessThanOrEqualTo(300);
            assertThat(trace.tokenRequests).as("one token request for one sign-in").hasSize(1);
        }
    }

    @Test
    void aWrongPasswordIsRefusedAtTheAuthorizationServerAndNothingIsIssued() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            page.navigate(Pages.APP_A + "/");
            Pages.awaitSelector(page, "[data-testid=login]");
            page.click("[data-testid=signin-local]");
            Pages.awaitSelector(page, "#username");
            page.fill("#username", "alice");
            page.fill("#password", "definitely-not-the-password");
            page.click("button[type=submit]");
            page.waitForURL(u -> u.contains("/login?error"));
            assertThat(page.url()).startsWith(Pages.AUTH);
            assertThat(trace.tokenRequests).isEmpty();
            assertThat(page.innerText("body").toLowerCase()).as("the sign-in form is shown again with a message").containsAnyOf("bad credentials", "invalid");
            assertThat(page.isVisible("#username")).isTrue();
        }
    }

    @Test
    void aForgedCallbackIsRejectedByTheClientLibraryAndLeavesNoToken() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            page.navigate(Pages.APP_A + "/callback?code=forged-code&state=forged-state");
            Pages.awaitSelector(page, "[data-testid=sign-in-error]");
            assertThat(page.isVisible("[data-testid=status]")).isFalse();
            assertThat(Pages.storageDump(page)).doesNotContain("access_token").doesNotContain("id_token");
            assertThat(Pages.jwtsIn(Pages.storageDump(page))).isEmpty();
            assertThat(trace.apiRequests).isEmpty();
            assertThat(page.innerText("body")).doesNotContain("forged-code");
        }
    }

    @Test
    void anUnauthenticatedVisitorToAProtectedPageIsSentToTheSignInChoiceNotAnError() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            page.navigate(Pages.APP_A + "/projects");
            Pages.awaitSelector(page, "[data-testid=login]");
            assertThat(page.url()).contains("/login").contains("next=");
            assertThat(page.isVisible("[data-testid=signin-local]")).isTrue();
            assertThat(page.isVisible("[data-testid=signin-federated]")).isTrue();
        }
    }

    @Test
    void anIdTokenWhoseNonceIsNotTheOneTheBrowserSentIsRejectedAndNothingIsKept() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            // an attacker-influenced authorization request: the nonce the Authorization Server sees (and puts in the ID token) differs from the one this browser remembers
            page.route(u -> u.startsWith(Pages.AUTH + "/oauth2/authorize"), route -> route.resume(new com.microsoft.playwright.Route.ResumeOptions()
                    .setUrl(route.request().url().replaceAll("nonce=[^&]*", "nonce=not-the-nonce-this-browser-sent"))));
            page.navigate(Pages.APP_A + "/");
            Pages.awaitSelector(page, "[data-testid=login]");
            page.click("[data-testid=signin-local]");
            Pages.awaitSelector(page, "#username");
            page.fill("#username", "alice");
            page.fill("#password", env("USER_ALICE_PASSWORD"));
            page.click("button[type=submit]");
            Pages.awaitSelector(page, "[data-testid=sign-in-error]");
            assertThat(page.isVisible("[data-testid=status]")).as("no session was established").isFalse();
            assertThat(Pages.jwtsIn(Pages.storageDump(page))).isEmpty();
            assertThat(Pages.storageDump(page)).doesNotContain("access_token");
        }
    }
}
