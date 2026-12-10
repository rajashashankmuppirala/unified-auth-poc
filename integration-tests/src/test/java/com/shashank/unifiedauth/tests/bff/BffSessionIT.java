package com.shashank.unifiedauth.tests.bff;

import static com.shashank.unifiedauth.tests.support.OAuthTestClient.env;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.nimbusds.jose.util.JSONObjectUtils;
import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import com.shashank.unifiedauth.tests.support.HttpClients;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * T163 (AC-040, AC-041, AC-042, SEC-008): BFF mode over real HTTP. A cookie-aware client plays the browser: server-side login through the real Authorization Server, then session
 * routes, CSRF, bearer isolation and logout. Runs only when the stack was started with {@code UAGP_BFF=true}.
 */
@Tag("public")
class BffSessionIT {

    static final String BFF = "https://bff.uagp.localhost:9444";
    static final Pattern JWT = Pattern.compile("eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]*");

    /** a "browser": one cookie jar, no automatic redirects, a record of everything it received */
    static final class Browser {
        final HttpClient http = HttpClients.client();
        final List<String> received = new ArrayList<>();
        final List<String> setCookies = new ArrayList<>();

        HttpResponse<String> send(String method, String url, String body, String... headers) throws Exception {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");      // a browser's Accept: the Authorization Server redirects browsers to its sign-in form
            for (int i = 0; i < headers.length; i += 2) b.header(headers[i], headers[i + 1]);
            b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
            HttpResponse<String> r = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
            received.add(r.body() + "\n" + r.headers().map());
            r.headers().allValues("set-cookie").forEach(setCookies::add);
            return r;
        }

        HttpResponse<String> get(String url, String... headers) throws Exception { return send("GET", url, null, headers); }

        String cookie(String name) {
            return http.cookieHandler().map(h -> ((java.net.CookieManager) h).getCookieStore().getCookies().stream().filter(c -> c.getName().equals(name)).map(java.net.HttpCookie::getValue).findFirst().orElse(null)).orElse(null);
        }

        /** server-side sign-in exactly as a browser would do it: BFF login URL, Authorization Server sign-in form, callback */
        String signIn(String user, String password, String idp) throws Exception {
            var oauth = new OAuthTestClient(http);
            String loc = get(BFF + "/oauth2/authorization/uagp").headers().firstValue("location").orElseThrow();
            assertThat(loc).startsWith("https://auth.uagp.localhost:9444/oauth2/authorize?");
            var authorize = get(loc);                                                  // not signed in: to the sign-in form
            assertThat(authorize.headers().firstValue("location").orElse("")).as("status " + authorize.statusCode() + " " + authorize.body().replaceAll("\\s+", " ").substring(0, Math.min(300, authorize.body().length()))).contains("/login");
            var login = oauth.login(user, password);
            String next = login.location();
            assertThat(next).as("sign-in failed").doesNotContain("error");
            var again = get(next.startsWith("http") ? next : OAuthTestClient.BASE + next);
            String callback = again.headers().firstValue("location").orElseThrow(() -> new AssertionError("authorize replay after sign-in: status " + again.statusCode() + " from " + next.replaceAll("(code_challenge|state|nonce)=[^&]*", "$1=X") + " body " + again.body().replaceAll("\\s+", " ").substring(0, Math.min(200, again.body().length()))));
            assertThat(callback).startsWith(BFF + "/login/oauth2/code/uagp?code=");
            var done = get(callback);
            assertThat(done.statusCode()).isEqualTo(302);
            assertThat(done.headers().firstValue("location").orElse("")).isIn("/", BFF + "/");
            return String.join("\n", done.headers().allValues("set-cookie"));
        }
    }

    @BeforeAll
    static void onlyInBffMode() { assumeTrue("true".equals(System.getenv("UAGP_BFF")), "needs UAGP_BFF=true"); }

    private static Browser signedIn(String user, String passwordEnv) throws Exception {
        Browser b = new Browser();
        b.signIn(user, env(passwordEnv), null);
        return b;
    }

    private static String xsrf(Browser b) throws Exception {
        b.get(BFF + "/bff/session");
        return b.cookie("XSRF-TOKEN");
    }

    @Test
    void serverSideLoginGivesOnlyAHardenedSessionCookieAndNoTokenAnywhere() throws Exception {
        Browser b = new Browser();
        String cookies = b.signIn("alice", env("USER_ALICE_PASSWORD"), null);
        assertThat(cookies).contains("__Host-uagp-bff=").contains("HttpOnly").containsIgnoringCase("SameSite=Lax").contains("Path=/");
        assertThat(cookies).as("the session cookie is host-only").doesNotContainIgnoringCase("Domain=");

        var status = b.get(BFF + "/bff/session");
        Map<String, Object> json = JSONObjectUtils.parse(status.body());
        assertThat(json).containsEntry("authenticated", true).containsEntry("mode", "bff");
        assertThat(json.get("userId")).isEqualTo(Gateway.userId("alice"));
        assertThat(((List<?>) json.get("scopes")).stream().map(String::valueOf).toList()).contains("project:read", "project:write", "pat:manage");
        assertThat(((List<?>) json.get("roles")).stream().map(String::valueOf).toList()).containsExactly("USER");

        assertThat(b.get(BFF + "/ui-api/projects").statusCode()).isEqualTo(200);
        assertThat(b.get(BFF + "/ui-api/reports").statusCode()).isEqualTo(200);
        assertThat(String.join("\n", b.received)).as("no JWT in anything the browser received (bodies and headers of the whole login and API use)").doesNotContain("access_token").doesNotContain("refresh_token")
                .satisfies(all -> assertThat(JWT.matcher(all).find()).isFalse());
        assertThat(b.cookie("__Host-uagp-bff")).isNotBlank();
    }

    @Test
    void theSessionRoutesDemandAnXsrfTokenForChangesAndAcceptOneThatMatchesTheCookie() throws Exception {
        Browser b = signedIn("alice", "USER_ALICE_PASSWORD");
        String body = "{\"name\":\"bff-" + System.nanoTime() + "\",\"visibility\":\"PRIVATE\"}";
        assertThat(b.send("POST", BFF + "/ui-api/projects", body, "Content-Type", "application/json").statusCode()).as("no CSRF token").isEqualTo(403);
        String token = xsrf(b);
        assertThat(token).isNotBlank();
        assertThat(b.send("POST", BFF + "/ui-api/projects", body, "Content-Type", "application/json", "X-XSRF-TOKEN", "not-the-token").statusCode()).as("wrong token").isEqualTo(403);
        var created = b.send("POST", BFF + "/ui-api/projects", body, "Content-Type", "application/json", "X-XSRF-TOKEN", token);
        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        assertThat(JSONObjectUtils.parse(created.body()).get("ownerId")).isEqualTo(Gateway.userId("alice"));
    }

    @Test
    void theCookieNeverAuthorizesTheStatelessApiAndTheStatelessApiNeverReadsCookies() throws Exception {
        Browser b = signedIn("alice", "USER_ALICE_PASSWORD");
        String session = b.cookie("__Host-uagp-bff");
        for (String host : new String[] {BFF, Gateway.BASE}) {
            var r = b.get(host + "/api/projects", "Cookie", "__Host-uagp-bff=" + session);
            assertThat(r.statusCode()).as("cookie only at " + host + "/api").isEqualTo(401);
            assertThat(r.headers().firstValue("location")).isEmpty();
        }
        String bearer = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read");
        var ok = new Browser().get(Gateway.BASE + "/api/projects", "Authorization", "Bearer " + bearer, "Cookie", "__Host-uagp-bff=garbage; other=1");
        assertThat(ok.statusCode()).as("a bearer request ignores any cookie").isEqualTo(200);
        assertThat(ok.headers().allValues("set-cookie")).as("and starts no session").isEmpty();
        var sessionWithBearer = new Browser().get(BFF + "/ui-api/projects", "Authorization", "Bearer " + bearer);
        assertThat(sessionWithBearer.statusCode()).as("a session route does not accept a bearer token").isEqualTo(401);
    }

    @Test
    void unauthenticatedScriptsAreAnsweredInJsonNeverRedirected() throws Exception {
        Browser anon = new Browser();
        for (String url : new String[] {BFF + "/ui-api/projects", BFF + "/api/projects", Gateway.BASE + "/api/projects"}) {
            var r = anon.get(url);
            assertThat(r.statusCode()).as(url).isEqualTo(401);
            assertThat(r.headers().firstValue("location")).as(url).isEmpty();
            assertThat(r.headers().firstValue("content-type").orElse("")).as(url).contains("json");
        }
        var status = anon.get(BFF + "/bff/session");
        assertThat(JSONObjectUtils.parse(status.body())).containsEntry("authenticated", false);
        assertThat(anon.send("POST", BFF + "/bff/logout", "{}", "Content-Type", "application/json").statusCode()).isIn(401, 403);
        assertThat(anon.get(Gateway.BASE + "/bff/session").body()).as("the session API exists on the BFF host only (on other hosts the path is just a client route)").doesNotContain("authenticated");
    }

    @Test
    void sessionRoutesGiveTheSameAuthorizationOutcomesAsTheBearerRoutes() throws Exception {
        Browser viewer = signedIn("victor", "USER_VICTOR_PASSWORD");
        String token = xsrf(viewer);
        assertThat(viewer.get(BFF + "/ui-api/projects").statusCode()).isEqualTo(200);
        assertThat(viewer.send("POST", BFF + "/ui-api/projects", "{\"name\":\"v\",\"visibility\":\"PRIVATE\"}", "Content-Type", "application/json", "X-XSRF-TOKEN", token).statusCode())
                .as("a viewer's session cannot write, exactly as a viewer's token cannot").isEqualTo(403);
        assertThat(viewer.get(BFF + "/ui-api/admin/pats").statusCode()).as("unlisted path").isEqualTo(403);
        String viewerBearer = Gateway.userToken("victor", "USER_VICTOR_PASSWORD", "openid project:read");
        assertThat(new Gateway().post("/api/projects", viewerBearer, "{\"name\":\"v\",\"visibility\":\"PRIVATE\"}").status()).isEqualTo(403);
    }

    @Test
    void logoutEndsTheSessionRevokesItsTokensLeavesPatsAloneAndTheOldCookieIsRefused() throws Exception {
        Browser b = signedIn("alice", "USER_ALICE_PASSWORD");
        String token = xsrf(b);
        var pat = b.send("POST", BFF + "/ui-api/pats", "{\"name\":\"bff-" + System.nanoTime() + "\",\"scopes\":[\"project:read\"]}", "Content-Type", "application/json", "X-XSRF-TOKEN", token);
        assertThat(pat.statusCode()).as(pat.body()).isEqualTo(201);
        String patValue = (String) JSONObjectUtils.parse(pat.body()).get("token");
        String oldSession = b.cookie("__Host-uagp-bff");

        assertThat(b.send("POST", BFF + "/bff/logout", "{}", "Content-Type", "application/json").statusCode()).as("logout needs the CSRF token").isEqualTo(403);
        var out = b.send("POST", BFF + "/bff/logout", "{}", "Content-Type", "application/json", "X-XSRF-TOKEN", token);
        assertThat(out.statusCode()).isEqualTo(200);
        String link = (String) JSONObjectUtils.parse(out.body()).get("centralLogoutUrl");
        assertThat(link).startsWith(BFF + "/bff/logout/central?ticket=");
        assertThat(JWT.matcher(out.body()).find()).as("the response carries a link, not a token").isFalse();

        var stale = new Browser().get(BFF + "/bff/session", "Cookie", "__Host-uagp-bff=" + oldSession);
        assertThat(JSONObjectUtils.parse(stale.body())).as("the old cookie is no longer a session").containsEntry("authenticated", false);
        assertThat(new Browser().get(BFF + "/ui-api/projects", "Cookie", "__Host-uagp-bff=" + oldSession).statusCode()).isEqualTo(401);
        assertThat(new Gateway().get("/api/projects", patValue).status()).as("PATs are untouched by logout").isEqualTo(200);

        var hop = b.get(link);
        assertThat(hop.statusCode()).isEqualTo(302);
        String authorizationServer = hop.headers().firstValue("location").orElseThrow();
        assertThat(authorizationServer).startsWith("https://auth.uagp.localhost:9444/connect/logout?id_token_hint=").contains("post_logout_redirect_uri=");
        assertThat(b.get(link).headers().firstValue("location").orElse("")).as("the link works once").isEqualTo("/");
        var ended = b.get(authorizationServer);
        assertThat(ended.headers().firstValue("location").orElse("")).isEqualTo("https://bff.uagp.localhost:9444/");
    }

    @Test
    void theOtherModesKeepWorkingWhileBffIsOn() throws Exception {
        String bearer = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read");
        assertThat(new Gateway().get("/api/projects", bearer).status()).isEqualTo(200);
    }
}
