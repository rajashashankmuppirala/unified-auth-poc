package com.shashank.unifiedauth.tests.auth;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.APP_A_REDIRECT;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.challenge;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.query;
import static com.shashank.unifiedauth.tests.support.OAuthTestClient.verifier;
import static org.assertj.core.api.Assertions.assertThat;

import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.BrowserType;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Playwright;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import com.shashank.unifiedauth.tests.support.TokenInspector;
import com.shashank.unifiedauth.tests.support.Tls;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * T048: federated sign-in with Keycloak in a real browser. Chromium trusts the server CA only by pinning that CA's public
 * key hash (--ignore-certificate-errors-spki-list); certificate errors are not blanket-ignored.
 */
@Tag("browser")
class FederationIT {

    static Playwright playwright; static Browser browser;

    static String caSpkiHash() throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(Path.of(System.getenv().getOrDefault("TRUSTSTORE", "/certs/truststore-server-ca.p12")))) { ks.load(in, env("KEYSTORE_PASSWORD").toCharArray()); }
        List<String> pins = new ArrayList<>();
        for (String alias : Collections.list(ks.aliases())) {
            X509Certificate cert = (X509Certificate) ks.getCertificate(alias);
            pins.add(Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(cert.getPublicKey().getEncoded())));
        }
        return String.join(",", pins);
    }

    @BeforeAll
    static void start() throws Exception {
        playwright = Playwright.create();
        browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true).setArgs(List.of("--ignore-certificate-errors-spki-list=" + caSpkiHash(), "--no-sandbox")));
    }

    @AfterAll
    static void stop() { if (browser != null) browser.close(); if (playwright != null) playwright.close(); }

    /** signs in through Keycloak; returns the redirect the browser was sent to at the application */
    private String federatedAuthorize(String kcUser, String kcPasswordEnv, String challenge) {
        AtomicReference<String> callback = new AtomicReference<>();
        try (BrowserContext ctx = browser.newContext()) {
            Page page = ctx.newPage();
            // the redirect to the application is read from the Authorization Server's response; the application itself is not involved
            page.onResponse(r -> { String loc = r.headers().get("location"); if (loc != null && loc.startsWith(APP_A_REDIRECT)) callback.set(loc); });
            page.navigate(OAuthTestClient.BASE + "/oauth2/authorize?response_type=code&client_id=spa-app-a&redirect_uri=" + java.net.URLEncoder.encode(APP_A_REDIRECT, java.nio.charset.StandardCharsets.UTF_8)
                    + "&scope=openid%20project:read%20report:read&state=st&nonce=nn&code_challenge=" + challenge + "&code_challenge_method=S256&idp=keycloak");
            try { page.waitForURL(u -> u.contains("idp.uagp.test"), new Page.WaitForURLOptions().setTimeout(10000)); }
            catch (RuntimeException e) { throw new AssertionError("browser stuck at " + page.url().replaceAll("[?].*", "") + " title=" + page.title()); }
            page.fill("#username", kcUser);
            page.fill("#password", env(kcPasswordEnv));
            page.click("#kc-login");
            try { page.waitForURL(u -> u.startsWith("https://app-a.uagp.test:8443/"), new Page.WaitForURLOptions().setTimeout(10000)); }
            catch (RuntimeException e) { throw new AssertionError("after sign-in the browser is at " + page.url().replaceAll("code=[^&]*", "code=X") + " text=" + page.innerText("body").replaceAll("\\s+", " ")); }
        }
        return callback.get();
    }

    private TokenInspector redeem(String redirect, String verifier) throws Exception {
        OAuthTestClient c = new OAuthTestClient();
        assertThat(query(redirect)).containsKey("code");
        var res = c.redeem("spa-app-a", APP_A_REDIRECT, query(redirect).get("code"), verifier);
        assertThat(res.status()).isEqualTo(200);
        assertThat(res.json()).doesNotContainKey("refresh_token");
        return TokenInspector.of((String) res.json().get("access_token")).verifiedWith(c.jwks());
    }

    @Test
    void twoUpstreamUsersWithTheSameEmailBecomeTwoSeparateViewersAndNoUpstreamDataLeaks() throws Exception {
        String v1 = verifier(), v2 = verifier();
        var erin = redeem(federatedAuthorize("erin", "KC_USER_ERIN_PASSWORD", challenge(v1)), v1);
        var frank = redeem(federatedAuthorize("frank", "KC_USER_FRANK_PASSWORD", challenge(v2)), v2);
        assertThat(erin.claims().getSubject()).startsWith("usr_").isNotEqualTo(frank.claims().getSubject());
        for (var t : List.of(erin, frank)) {
            assertThat(t.claims().getIssuer()).isEqualTo("https://auth.uagp.test:8443");
            assertThat(t.claims().getStringListClaim("roles")).containsExactly("VIEWER");
            assertThat(t.claims().getStringListClaim("scope")).doesNotContain("project:write", "report:generate");
            assertThat(t.claims().getClaims().keySet()).as("no upstream claims are copied").doesNotContain("email", "preferred_username", "realm_access", "resource_access", "azp", "sid");
        }
    }

    @Test
    void anUpstreamUserWhoseEmailMatchesALocalUserDoesNotBecomeThatUser() throws Exception {
        String v = verifier();
        var upstream = redeem(federatedAuthorize("alice.upstream", "KC_USER_ALICE_UPSTREAM_PASSWORD", challenge(v)), v);
        assertThat(upstream.claims().getSubject()).isNotEqualTo("usr_00000000-0000-0000-0000-000000000001");
        assertThat(upstream.claims().getStringListClaim("roles")).containsExactly("VIEWER");
    }

    @Test
    void aReturningFederatedUserKeepsTheSameLocalIdentifier() throws Exception {
        String v1 = verifier(), v2 = verifier();
        var first = redeem(federatedAuthorize("erin", "KC_USER_ERIN_PASSWORD", challenge(v1)), v1);
        var second = redeem(federatedAuthorize("erin", "KC_USER_ERIN_PASSWORD", challenge(v2)), v2);
        assertThat(second.claims().getSubject()).isEqualTo(first.claims().getSubject());
    }

    @Test
    void aCallbackWithAnUnknownStateCreatesNoSession() throws Exception {
        OAuthTestClient c = new OAuthTestClient();
        var r = c.get("/login/oauth2/code/keycloak?code=forged&state=forged");
        assertThat(r.location()).as("refused with the uniform failure").contains("/login?error");
        var after = c.get("/oauth2/authorize?response_type=code&client_id=spa-app-a&redirect_uri=" + java.net.URLEncoder.encode(APP_A_REDIRECT, java.nio.charset.StandardCharsets.UTF_8)
                + "&scope=openid&state=st&code_challenge=" + challenge(verifier()) + "&code_challenge_method=S256");
        assertThat(after.status()).as("still unauthenticated").isIn(302, 401);
        assertThat(String.valueOf(after.location())).as("no code issued").doesNotContain("code=");
    }

    @Test
    void aForgedCodeWithAGenuineStateCreatesNoSessionAndIssuesNoCode() throws Exception {
        String cookie, state;
        try (BrowserContext ctx = browser.newContext()) {
            Page page = ctx.newPage();
            page.navigate(OAuthTestClient.BASE + "/oauth2/authorize?response_type=code&client_id=spa-app-a&redirect_uri=" + java.net.URLEncoder.encode(APP_A_REDIRECT, java.nio.charset.StandardCharsets.UTF_8)
                    + "&scope=openid&state=st&nonce=nn&code_challenge=" + challenge(verifier()) + "&code_challenge_method=S256&idp=keycloak");
            page.waitForURL(u -> u.contains("idp.uagp.test"));      // a genuine federated login is now in progress: the session holds the saved request and the state
            state = query(page.url()).get("state");
            cookie = ctx.cookies().stream().filter(c -> c.name.equals("__Host-uagp-as")).map(c -> c.name + "=" + c.value).findFirst().orElseThrow();
        }
        assertThat(state).isNotBlank();
        OAuthTestClient c = new OAuthTestClient();
        var callback = c.get("/login/oauth2/code/keycloak?code=forged-code&state=" + java.net.URLEncoder.encode(state, java.nio.charset.StandardCharsets.UTF_8), "Cookie", cookie);
        assertThat(String.valueOf(callback.location())).contains("/login?error").doesNotContain("code=");
        var after = c.get("/oauth2/authorize?response_type=code&client_id=spa-app-a&redirect_uri=" + java.net.URLEncoder.encode(APP_A_REDIRECT, java.nio.charset.StandardCharsets.UTF_8)
                + "&scope=openid&state=st&code_challenge=" + challenge(verifier()) + "&code_challenge_method=S256", "Cookie", cookie);
        assertThat(String.valueOf(after.location())).as("the session is still unauthenticated: no code issued").doesNotContain("code=").doesNotStartWith(APP_A_REDIRECT + "?code");
    }
}
