package com.shashank.unifiedauth.tests.browser;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static org.assertj.core.api.Assertions.assertThat;

import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Response;
import com.shashank.unifiedauth.tests.browser.support.Browsers;
import com.shashank.unifiedauth.tests.browser.support.Pages;
import com.shashank.unifiedauth.tests.browser.support.Pages.Trace;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T133: no internal service access token ever reaches browser JavaScript, and what the browser does keep is limited to the external token in memory. */
@Tag("browser")
class TokenExposureIT {

    static final Set<String> ALLOWED_SESSION_KEYS = Set.of("nonce", "PKCE_verifier", "requested_route", "session_state", "uagp.returning", "uagp.auto.at", "uagp.reauth.at");

    @Test
    void noInternalTokenAndNoSecretIsVisibleToTheBrowserAcrossARealSession() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            var signIn = Pages.signInLocal(page, trace, Pages.APP_A, "alice", env("USER_ALICE_PASSWORD"));
            String external = signIn.accessToken();

            // exercise every Gateway-backed screen, reading each response at the moment it arrives
            Response projects = Pages.during(page, trace, r -> Pages.isApiCall(r, "/api/projects"), () -> page.click("[data-testid=nav-projects]"));
            Response pats = Pages.during(page, trace, r -> Pages.isApiCall(r, "/api/pats"), () -> page.click("[data-testid=nav-pats]"));
            Response context = Pages.during(page, trace, r -> Pages.isApiCall(r, "/api/demo/context"), () -> page.click("[data-testid=nav-architecture]"));
            Pages.awaitSelector(page, "[data-testid=demo-context]");
            List<Response> apiResponses = List.of(projects, pats, context);

            // 1. only the external token was ever sent, and only to /api on the Gateway
            assertThat(trace.apiRequests).isNotEmpty().allSatisfy(c -> {
                assertThat(c.url()).startsWith(Pages.APP_A + "/api/");
                assertThat(c.requestHeaders().get("authorization")).isEqualTo("Bearer " + external);
            });

            // 2. nothing the Gateway answered carries a credential
            for (Response r : apiResponses) {
                Map<String, String> headers = r.allHeaders();
                assertThat(headers).as(r.url()).doesNotContainKeys("authorization", "set-cookie", "x-internal-token", "proxy-authorization");
                assertThat(headers.values().toString()).as("no token in any response header of " + r.url()).doesNotContain("eyJ");
                assertThat(Pages.jwtsIn(r.text())).as("no token in the body of " + r.url()).isEmpty();
            }
            assertThat(context.headers().get("x-uagp-exchange")).as("the exchange outcome is reported, not the token").matches("aud=service-a;outcome=issued");

            // 3. every JWT-shaped string the browser ever received is an external token; none is an internal one
            List<String> seen = new ArrayList<>();
            for (String body : trace.readableBodies()) seen.addAll(Pages.jwtsIn(body));
            seen.addAll(Pages.jwtsIn(page.content()));
            seen.addAll(Pages.jwtsIn(page.innerText("body")));
            assertThat(seen).as("the browser received at least its own tokens").isNotEmpty();
            for (String jwt : seen) {
                Map<String, Object> claims = Pages.payload(jwt);
                assertThat(claims.get("token_use")).as("a token the browser holds is external or an ID token").isNotEqualTo("internal");
                assertThat(String.valueOf(claims.get("aud"))).as("never audienced for a service").doesNotContain("service-a", "service-b", "identity-api");
            }

            // 4. what the page keeps: nothing token-shaped in storage or cookies; the access token lives only in memory
            String dump = Pages.storageDump(page);
            assertThat(Pages.jwtsIn(dump)).isEmpty();
            assertThat(dump).doesNotContain(external).doesNotContain("access_token").doesNotContain("refresh_token").doesNotContain("id_token");
            assertThat(Pages.sessionStorageKeys(page)).allMatch(ALLOWED_SESSION_KEYS::contains);
            assertThat(page.evaluate("() => localStorage.length")).isEqualTo(0);
            assertThat(ctx.cookies(Pages.APP_A)).as("the applications set no cookie").isEmpty();
            assertThat(page.content()).doesNotContain(external);

            // 5. no client secret anywhere in what was served: no secret value from this environment, and the application's own client configuration has none.
            //    (The OAuth library's code mentions the word "client_secret" because it can serve confidential clients; what matters is that none is configured here.)
            List<String> secrets = new ArrayList<>();
            for (String name : List.of("BFF_CLIENT_SECRET", "AUTOMATION_CLIENT_SECRET", "KEYCLOAK_AS_CLIENT_SECRET", "GATEWAY_EXCHANGE_SECRET", "SERVICE_A_CLIENT_SECRET")) secrets.add(env(name));
            boolean sawConfiguration = false;
            for (String asset : trace.responses.stream().map(Response::url).filter(u -> u.startsWith(Pages.APP_A) && u.endsWith(".js")).distinct().toList()) {
                String js = String.valueOf(page.evaluate("u => fetch(u).then(r => r.text())", asset));
                for (String secret : secrets) assertThat(js).as(asset + " must not contain a secret value").doesNotContain(secret);
                int at = js.indexOf("clientId:\"spa-app-a\"");
                if (at >= 0) {
                    sawConfiguration = true;
                    String configuration = js.substring(Math.max(0, at - 200), Math.min(js.length(), at + 300));
                    assertThat(configuration).as("the registered client configuration").doesNotContainIgnoringCase("secret");
                }
            }
            assertThat(sawConfiguration).as("the application's client configuration was found in the served code").isTrue();
        }
    }

    @Test
    void theArchitecturePageExplainsTheRequestWithoutShowingAnyToken() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            Pages.signInLocal(page, trace, Pages.APP_A, "alice", env("USER_ALICE_PASSWORD"));
            page.click("[data-testid=nav-architecture]");
            Pages.awaitSelector(page, "[data-testid=demo-context]");
            assertThat(page.innerText("[data-testid=ctx-mechanism]")).isNotBlank();
            assertThat(page.innerText("[data-testid=ctx-request-id]")).isNotBlank();
            assertThat(page.innerText("[data-testid=ctx-audience]")).isEqualTo("service-a");
            assertThat(page.innerText("[data-testid=ctx-exchange]")).isEqualTo("aud=service-a;outcome=issued");
            assertThat(page.innerText("[data-testid=flow-steps]")).contains("Authorization Code with PKCE", "internal token");
            assertThat(Pages.jwtsIn(page.innerText("body"))).isEmpty();
            assertThat(page.innerText("body")).doesNotContain("Bearer ");
            assertThat(page.innerText("[data-testid=flow-log]")).contains("/api/demo/context", "200");
        }
    }

    @Test
    void theCorrelationIdTheBrowserSeesIsTheOneTheServiceUsed() {
        try (BrowserContext ctx = Browsers.newContext()) {
            Page page = ctx.newPage();
            Trace trace = Trace.attach(page);
            Pages.signInLocal(page, trace, Pages.APP_A, "alice", env("USER_ALICE_PASSWORD"));
            Response r = Pages.during(page, trace, x -> Pages.isApiCall(x, "/api/demo/context"), () -> page.click("[data-testid=nav-architecture]"));
            Pages.awaitSelector(page, "[data-testid=demo-context]");
            assertThat(page.innerText("[data-testid=ctx-request-id]")).isEqualTo(r.headers().get("x-request-id"));
        }
    }
}
