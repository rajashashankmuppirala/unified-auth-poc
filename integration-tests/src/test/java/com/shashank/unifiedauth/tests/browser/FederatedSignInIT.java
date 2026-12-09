package com.shashank.unifiedauth.tests.browser;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static org.assertj.core.api.Assertions.assertThat;

import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.Page;
import com.shashank.unifiedauth.tests.browser.support.Browsers;
import com.shashank.unifiedauth.tests.browser.support.Pages;
import com.shashank.unifiedauth.tests.browser.support.Pages.Trace;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T127: sign-in through the upstream provider produces the same kind of session and token as a local sign-in, and nothing upstream reaches the browser's application. */
@Tag("browser")
class FederatedSignInIT {

    @Test
    void federatedSignInSucceedsAndLooksLikeAnyOtherLocalIdentity() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            var signIn = Pages.signInFederated(page, trace, Pages.APP_A, "erin", env("KC_USER_ERIN_PASSWORD"));
            assertThat(Pages.query(signIn.authorizeUrl())).as("the application asked for the federated login with a hint, nothing more").containsEntry("idp", "keycloak").containsEntry("code_challenge_method", "S256");
            assertThat(page.innerText("[data-testid=status-roles]")).isEqualTo("VIEWER");
            String scopes = page.innerText("[data-testid=status-scopes]");
            assertThat(scopes).contains("project:read", "report:read").doesNotContain("project:write", "report:generate", "project:admin");
            Map<String, Object> claims = Pages.payload(signIn.accessToken());
            assertThat(String.valueOf(claims.get("sub"))).startsWith("usr_");
            assertThat(claims.get("iss")).isEqualTo(Pages.AUTH);
            assertThat(claims.keySet()).as("no upstream claim is copied").doesNotContain("email", "preferred_username", "realm_access", "resource_access", "sid", "azp");
            assertThat(trace.tokenRequests).hasSize(1);
            assertThat(Pages.form(trace.tokenRequests.get(0).postData())).doesNotContainKey("client_secret");
            assertThat(Pages.storageDump(page)).doesNotContain("keycloak").doesNotContain("idp.uagp.localhost");
        }
    }

    @Test
    void aFederatedUserIsReadOnlyInTheApplicationBecauseOfTheViewerRole() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            Pages.signInFederated(page, trace, Pages.APP_A, "erin", env("KC_USER_ERIN_PASSWORD"));
            page.click("a[href='/projects'].btn");
            Pages.awaitSelector(page, "[data-testid=projects]");
            assertThat(page.isVisible("[data-testid=read-only]")).isTrue();
            assertThat(page.isVisible("[data-testid=project-form]")).isFalse();
        }
    }
}
