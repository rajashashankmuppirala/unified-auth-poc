package com.shashank.unifiedauth.tests.browser.support;


import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.BrowserType;
import com.microsoft.playwright.Playwright;
import java.util.ArrayList;
import java.util.List;

/** One Chromium instance with local demo hostnames mapped to their container addresses. */
public final class Browsers {

    private static Playwright playwright;
    private static Browser browser;

    private Browsers() { }

    private static String hostResolverRules() throws java.net.UnknownHostException {
        List<String> rules = new ArrayList<>();
        for (String host : List.of("app-a", "app-b", "bff", "auth", "idp")) {
            String name = host + ".uagp.localhost";
            rules.add("MAP " + name + " " + java.net.InetAddress.getByName(name).getHostAddress());
        }
        return "--host-resolver-rules=" + String.join(", ", rules);
    }

    private static String gatewayCaPin() throws Exception {
        var key = com.shashank.unifiedauth.tests.support.HttpClients.gatewayCaCertificate().getPublicKey();
        byte[] hash = java.security.MessageDigest.getInstance("SHA-256").digest(key.getEncoded());
        return "--ignore-certificate-errors-spki-list=" + java.util.Base64.getEncoder().encodeToString(hash);
    }

    public static synchronized Browser browser() {
        if (browser == null) {
            try {
                playwright = Playwright.create();
                browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true).setArgs(List.of(hostResolverRules(), gatewayCaPin(), "--no-sandbox")));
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
