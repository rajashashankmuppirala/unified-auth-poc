package com.shashank.unifiedauth.tests.browser.support;

import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Request;
import com.microsoft.playwright.Response;
import com.microsoft.playwright.options.Cookie;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Navigation and observation helpers for the two applications (T125). Everything recorded here is what the BROWSER itself saw. */
public final class Pages {

    public static final String APP_A = "https://app-a.uagp.localhost:9444";
    public static final String APP_B = "https://app-b.uagp.localhost:9444";
    public static final String APP_BFF = "https://bff.uagp.localhost:9444";
    public static final String AUTH = "https://auth.uagp.localhost:9444";
    static final double TIMEOUT = 20_000;
    public static final Pattern JWT = Pattern.compile("eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]*");

    private Pages() { }

    /** a request and its (possibly absent) response as the browser observed them */
    public record Call(String method, String url, String postData, Map<String, String> requestHeaders) { }

    /** Events seen by one page: authorization requests, token requests, API calls, navigations to the sign-in page, and every response. */
    public static final class Trace {
        public final List<String> authorizeUrls = new CopyOnWriteArrayList<>();
        public final List<Call> tokenRequests = new CopyOnWriteArrayList<>();
        public final List<Call> revokeRequests = new CopyOnWriteArrayList<>();
        public final List<Call> apiRequests = new CopyOnWriteArrayList<>();
        public final List<String> signInPageVisits = new CopyOnWriteArrayList<>();
        public final List<Response> responses = new CopyOnWriteArrayList<>();
        /** bodies read at the moment an action completed (the browser may drop a body after navigation) */
        public final List<String> bodies = new CopyOnWriteArrayList<>();
        public final List<String> consoleErrors = new CopyOnWriteArrayList<>();

        public static Trace attach(Page page) {
            Trace t = new Trace();
            page.onRequest(r -> t.request(r));
            page.onResponse(t.responses::add);
            page.onConsoleMessage(m -> { if ("error".equals(m.type())) t.consoleErrors.add(m.text()); });
            return t;
        }

        private void request(Request r) {
            String url = r.url();
            if (url.startsWith(AUTH + "/oauth2/authorize") && r.isNavigationRequest()) authorizeUrls.add(url);
            if (url.startsWith(AUTH + "/oauth2/token") && "POST".equals(r.method())) tokenRequests.add(new Call(r.method(), url, r.postData(), r.headers()));
            if (url.startsWith(AUTH + "/oauth2/revoke") && "POST".equals(r.method())) revokeRequests.add(new Call(r.method(), url, r.postData(), r.headers()));
            if (url.contains("/api/") || url.contains("/ui-api/")) apiRequests.add(new Call(r.method(), url, r.postData(), r.headers()));
            if (url.startsWith(AUTH + "/login") && r.isNavigationRequest() && "GET".equals(r.method())) signInPageVisits.add(url);
        }

        /** the text of every response still readable (some are dropped by the browser on navigation) */
        public List<String> readableBodies() {
            List<String> out = new ArrayList<>(bodies);
            for (Response r : responses) { try { out.add(r.text()); } catch (RuntimeException ignored) { /* redirect or evicted */ } }
            return out;
        }
    }

    public record SignIn(String authorizeUrl, Call tokenRequest, Map<String, Object> tokenResponse) {
        public String accessToken() { return (String) tokenResponse.get("access_token"); }
        public String idToken() { return (String) tokenResponse.get("id_token"); }
    }

    /** waits for an element; on timeout the failure says where the browser was and what it showed (never any token: long values are masked) */
    public static void awaitSelector(Page page, String selector) {
        try {
            page.waitForSelector(selector, new Page.WaitForSelectorOptions().setTimeout(TIMEOUT));
        } catch (RuntimeException e) {
            String text;
            try { text = page.innerText("body").replaceAll("\\s+", " "); } catch (RuntimeException x) { text = "(no body)"; }
            throw new AssertionError("waiting for " + selector + ": the browser is at " + page.url().replaceAll("(code|state|id_token_hint)=[^&]*", "$1=X") + " showing: "
                    + text.replaceAll("[A-Za-z0-9_-]{40,}", "…").substring(0, Math.min(text.length(), 300)));
        }
    }

    /** reads the response body of the action's first matching call, at the moment it completes */
    public static Response during(Page page, Trace trace, java.util.function.Predicate<Response> match, Runnable action) {
        Response r = page.waitForResponse(match::test, new Page.WaitForResponseOptions().setTimeout(TIMEOUT), action);
        try { trace.bodies.add(r.text()); } catch (RuntimeException ignored) { /* no body */ }
        return r;
    }

    public static boolean isTokenCall(Response r) { return r.url().startsWith(AUTH + "/oauth2/token") && "POST".equals(r.request().method()); }

    public static boolean isApiCall(Response r, String suffix) { return (r.url().contains("/api/") || r.url().contains("/ui-api/")) && r.url().endsWith(suffix); }

    /** start at the application, choose the sign-in method, authenticate at the Authorization Server, land on the status page */
    public static SignIn signInLocal(Page page, Trace trace, String origin, String user, String password) {
        openLogin(page, origin);
        page.click("[data-testid=signin-local]");
        awaitSelector(page, "#username");
        page.fill("#username", user);
        page.fill("#password", password);
        Response token = during(page, trace, Pages::isTokenCall, () -> page.click("button[type=submit]"));
        return finish(page, trace, token);
    }

    public static SignIn signInFederated(Page page, Trace trace, String origin, String kcUser, String kcPassword) {
        openLogin(page, origin);
        page.click("[data-testid=signin-federated]");
        page.waitForURL(u -> u.contains("idp.uagp.localhost"), new Page.WaitForURLOptions().setTimeout(TIMEOUT));
        page.fill("#username", kcUser);
        page.fill("#password", kcPassword);
        Response token = during(page, trace, Pages::isTokenCall, () -> page.click("#kc-login"));
        return finish(page, trace, token);
    }

    /** the second application: the central session exists, so no credentials are typed */
    public static SignIn signInWithExistingSession(Page page, Trace trace, String origin) {
        openLogin(page, origin);
        Response token = during(page, trace, Pages::isTokenCall, () -> page.click("[data-testid=signin-local]"));
        return finish(page, trace, token);
    }

    /** BFF mode: the same screens, but the sign-in is completed by the Gateway on the server; the browser never sees a code exchange */
    public static void signInBff(Page page, Trace trace, String user, String password, boolean federated) {
        openLogin(page, APP_BFF);
        page.click(federated ? "[data-testid=signin-federated]" : "[data-testid=signin-local]");
        if (federated) {
            page.waitForURL(u -> u.contains("idp.uagp.localhost"), new Page.WaitForURLOptions().setTimeout(TIMEOUT));
            page.fill("#username", user);
            page.fill("#password", password);
            page.click("#kc-login");
        } else {
            awaitSelector(page, "#username");
            page.fill("#username", user);
            page.fill("#password", password);
            page.click("button[type=submit]");
        }
        awaitSelector(page, "[data-testid=status]");
    }

    /** BFF mode when a central session already exists: no credentials, one click */
    public static void signInBffWithExistingSession(Page page) {
        openLogin(page, APP_BFF);
        page.click("[data-testid=signin-local]");
        awaitSelector(page, "[data-testid=status]");
    }

    private static void openLogin(Page page, String origin) {
        page.navigate(origin + "/");
        awaitSelector(page, "[data-testid=login]");
    }

    private static SignIn finish(Page page, Trace trace, Response token) {
        awaitSelector(page, "[data-testid=status]");
        try {
            Map<String, Object> json = JSONObjectUtils.parse(token.text());
            String authorize = trace.authorizeUrls.isEmpty() ? null : trace.authorizeUrls.get(trace.authorizeUrls.size() - 1);
            Call tokenCall = trace.tokenRequests.get(trace.tokenRequests.size() - 1);
            return new SignIn(authorize, tokenCall, json);
        } catch (java.text.ParseException e) {
            throw new AssertionError("the token response was not JSON");
        }
    }

    public static Map<String, String> form(String body) {
        Map<String, String> out = new java.util.LinkedHashMap<>();
        if (body == null) return out;
        for (String pair : body.split("&")) {
            int i = pair.indexOf('=');
            if (i > 0) out.put(java.net.URLDecoder.decode(pair.substring(0, i), java.nio.charset.StandardCharsets.UTF_8), java.net.URLDecoder.decode(pair.substring(i + 1), java.nio.charset.StandardCharsets.UTF_8));
        }
        return out;
    }

    public static Map<String, String> query(String url) {
        int q = url.indexOf('?');
        return q < 0 ? Map.of() : form(url.substring(q + 1));
    }

    /** everything the page keeps in the browser: both storages and the cookies visible to script */
    public static String storageDump(Page page) {
        return String.valueOf(page.evaluate("() => JSON.stringify({local: {...localStorage}, session: {...sessionStorage}, cookie: document.cookie})"));
    }

    public static List<String> sessionStorageKeys(Page page) {
        Object keys = page.evaluate("() => Object.keys(sessionStorage)");
        List<String> out = new ArrayList<>();
        if (keys instanceof List<?> l) for (Object k : l) out.add(String.valueOf(k));
        return out;
    }

    public static List<String> jwtsIn(String text) {
        List<String> out = new ArrayList<>();
        Matcher m = JWT.matcher(text == null ? "" : text);
        while (m.find()) out.add(m.group());
        return out;
    }

    public static Map<String, Object> payload(String jwt) {
        try {
            return JSONObjectUtils.parse(new String(java.util.Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), java.nio.charset.StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new AssertionError("not a JWT");
        }
    }

    /** end the central session at the Authorization Server without touching any application's state (a stand-in for the session ending on its own) */
    public static void dropCentralSession(BrowserContext ctx) {
        List<Cookie> cookies = ctx.cookies(AUTH);
        if (cookies.stream().noneMatch(c -> c.name.equals("__Host-uagp-as"))) throw new AssertionError("no central session cookie to drop");
        ctx.clearCookies(new BrowserContext.ClearCookiesOptions().setName("__Host-uagp-as"));
    }

    public static boolean hasCentralSession(BrowserContext ctx) {
        return ctx.cookies(AUTH).stream().anyMatch(c -> c.name.equals("__Host-uagp-as"));
    }
}
