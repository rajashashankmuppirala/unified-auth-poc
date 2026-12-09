package com.shashank.unifiedauth.tests.browser.support;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;

import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.BrowserType;
import com.microsoft.playwright.Playwright;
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

/**
 * One headless Chromium for the browser suite (T125). The browser trusts the development server CA ONLY by pinning that CA's public-key hash
 * ({@code --ignore-certificate-errors-spki-list}); certificate errors are never blanket-ignored, so a wrong certificate still fails a test.
 */
public final class Browsers {

    private static Playwright playwright;
    private static Browser browser;

    private Browsers() { }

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

    public static synchronized Browser browser() {
        if (browser == null) {
            try {
                playwright = Playwright.create();
                browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true).setArgs(List.of("--ignore-certificate-errors-spki-list=" + caSpkiHash(), "--no-sandbox")));
            } catch (Exception e) {
                throw new IllegalStateException("could not start the browser: " + e.getMessage(), e);
            }
            Runtime.getRuntime().addShutdownHook(new Thread(() -> { try { browser.close(); playwright.close(); } catch (RuntimeException ignored) { } }));
        }
        return browser;
    }

    /** a fresh context: its own cookies and storage, like a private window */
    public static BrowserContext newContext() { return browser().newContext(); }
}
