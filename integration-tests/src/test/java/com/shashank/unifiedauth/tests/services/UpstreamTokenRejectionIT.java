package com.shashank.unifiedauth.tests.services;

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
import com.shashank.unifiedauth.tests.support.Exchange;
import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * T085 (AC-023, SEC-003): a REAL token from the upstream identity provider, and a PAT-shaped string, are refused by the Gateway and by the services.
 * The upstream token is obtained by really signing in at Keycloak in a browser and redeeming the code at Keycloak's token endpoint; the code is never
 * handed to the Authorization Server, so this is exactly the token an attacker holding an upstream account could present.
 */
@Tag("browser")
class UpstreamTokenRejectionIT {

    static final String KC = "https://idp.uagp.test:8443/realms/uagp/protocol/openid-connect";
    static final String CALLBACK = "https://auth.uagp.test:8443/login/oauth2/code/keycloak";
    static Playwright playwright; static Browser browser;

    @BeforeAll
    static void start() throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(Path.of(System.getenv().getOrDefault("TRUSTSTORE", "/certs/truststore-server-ca.p12")))) { ks.load(in, env("KEYSTORE_PASSWORD").toCharArray()); }
        List<String> pins = new ArrayList<>();
        for (String a : Collections.list(ks.aliases())) pins.add(Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(((X509Certificate) ks.getCertificate(a)).getPublicKey().getEncoded())));
        playwright = Playwright.create();
        browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true).setArgs(List.of("--ignore-certificate-errors-spki-list=" + String.join(",", pins), "--no-sandbox")));
    }

    @AfterAll static void stop() { if (browser != null) browser.close(); if (playwright != null) playwright.close(); }

    /** @return {access_token, id_token} issued by Keycloak itself */
    static String[] keycloakTokens() throws Exception {
        String verifier = verifier();
        AtomicReference<String> location = new AtomicReference<>();
        try (BrowserContext ctx = browser.newContext()) {
            Page page = ctx.newPage();
            page.onResponse(r -> { String loc = r.headers().get("location"); if (loc != null && loc.startsWith(CALLBACK)) location.compareAndSet(null, loc); });
            page.navigate(KC + "/auth?response_type=code&client_id=uagp-authorization-server&scope=openid&state=upstream-check&redirect_uri=" + java.net.URLEncoder.encode(CALLBACK, "UTF-8")
                    + "&code_challenge=" + challenge(verifier) + "&code_challenge_method=S256");
            page.fill("#username", "erin");
            page.fill("#password", env("KC_USER_ERIN_PASSWORD"));
            page.click("#kc-login");
            long until = System.currentTimeMillis() + 15000;
            while (location.get() == null && System.currentTimeMillis() < until) Thread.sleep(100);
        }
        assertThat(location.get()).as("Keycloak redirected with a code").isNotNull();
        String code = query(location.get()).get("code");
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "authorization_code"); form.put("code", code); form.put("redirect_uri", CALLBACK); form.put("code_verifier", verifier);
        var r = new OAuthTestClient().post("https://idp.uagp.internal:8444/realms/uagp/protocol/openid-connect/token", form, "Authorization", OAuthTestClient.basic("uagp-authorization-server", env("KEYCLOAK_AS_CLIENT_SECRET")));
        assertThat(r.status()).as("Keycloak token endpoint").isEqualTo(200);
        return new String[] {(String) r.json().get("access_token"), (String) r.json().get("id_token")};
    }

    HttpResponse<String> service(String path, String token) throws Exception {
        return Exchange.tomcatClient("api-gateway.p12").send(HttpRequest.newBuilder(URI.create("https://tomcat.uagp.internal:8443" + path)).header("Authorization", "Bearer " + token).GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void aRealUpstreamTokenAndAPatShapedStringAreRefusedAtTheGatewayAndAtBothServices() throws Exception {
        String[] kc = keycloakTokens();
        String pat = "pat_0123456789abcdef_" + "A".repeat(43);
        Gateway gw = new Gateway();
        for (String token : new String[] {kc[0], kc[1], pat}) {
            var viaGateway = gw.get("/api/projects", token);
            assertThat(viaGateway.status()).isEqualTo(401);
            assertThat(viaGateway.body()).doesNotContain("eyJ");
            assertThat(gw.get("/api/reports", token).status()).isEqualTo(401);
            for (String path : new String[] {"/service-a/api/projects", "/service-b/api/reports"}) {
                var direct = service(path, token);
                assertThat(direct.statusCode()).as("%s", path).isEqualTo(401);
                assertThat(direct.body()).doesNotContain("eyJ").doesNotContain("audience");
            }
        }
        // the upstream token is also useless as an exchange subject
        var asClient = Exchange.as("api-gateway.p12");
        assertThat(Exchange.error(Exchange.exchange(asClient, "api-gateway", kc[0], "service-a", "project:read"))).isEqualTo("invalid_request");
        assertThat(Exchange.error(Exchange.exchange(asClient, "api-gateway", kc[1], "service-a", "project:read"))).isEqualTo("invalid_request");
    }
}
