package com.shashank.unifiedauth.tests.support;

import com.nimbusds.jose.jwk.JWKSet;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import com.nimbusds.jose.util.JSONObjectUtils;

/** Real HTTP protocol calls against the Authorization Server: browser-style login, authorization-code with PKCE, token calls. */
public final class OAuthTestClient {

    public static final String BASE = System.getenv().getOrDefault("AUTH_BASE", "https://auth.uagp.localhost:9444");
    public static final String APP_A_REDIRECT = "https://app-a.uagp.localhost:9444/callback";

    public record Response(int status, String body, java.net.http.HttpHeaders headers) {
        public String location() { return headers.firstValue("location").orElse(null); }
        public Map<String, Object> json() { try { return JSONObjectUtils.parse(body); } catch (Exception e) { throw new AssertionError("body is not JSON (status " + status + ")"); } }
    }

    private final HttpClient http;
    private final String privateAuthorization;

    public OAuthTestClient() { this(HttpClients.client()); }

    public OAuthTestClient(HttpClient http) { this(http, null); }

    OAuthTestClient(HttpClient http, String privateAuthorization) {
        this.http = http;
        this.privateAuthorization = privateAuthorization;
    }

    public static String env(String name) {
        String v = System.getenv(name);
        if (v == null || v.isBlank()) throw new IllegalStateException(name + " is not set in the runner environment");
        return v;
    }

    public static String verifier() { byte[] b = new byte[32]; new SecureRandom().nextBytes(b); return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }

    public static String challenge(String verifier) {
        try { return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII))); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }

    static String enc(String s) { return URLEncoder.encode(s, StandardCharsets.UTF_8); }

    public Response get(String url, String... headers) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url.startsWith("http") ? url : BASE + url));
        for (int i = 0; i < headers.length; i += 2) b.header(headers[i], headers[i + 1]);
        return send(b.GET().build());
    }

    public Response post(String path, Map<String, String> form, String... headers) throws Exception {
        StringBuilder body = new StringBuilder();
        form.forEach((k, v) -> body.append(body.length() == 0 ? "" : "&").append(enc(k)).append('=').append(enc(v)));
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(path.startsWith("http") ? path : BASE + path)).header("Content-Type", "application/x-www-form-urlencoded");
        for (int i = 0; i < headers.length; i += 2) b.header(headers[i], headers[i + 1]);
        if (privateAuthorization != null && path.startsWith(Exchange.PRIVATE + "/")
                && java.util.stream.IntStream.range(0, headers.length / 2).noneMatch(i -> headers[2 * i].equalsIgnoreCase("Authorization"))) {
            b.header("Authorization", privateAuthorization);
        }
        return send(b.POST(HttpRequest.BodyPublishers.ofString(body.toString())).build());
    }

    private Response send(HttpRequest r) throws Exception {
        HttpResponse<String> res = http.send(r, HttpResponse.BodyHandlers.ofString());
        return new Response(res.statusCode(), res.body(), res.headers());
    }

    public static String basic(String id, String secret) { return "Basic " + Base64.getEncoder().encodeToString((id + ":" + secret).getBytes(StandardCharsets.UTF_8)); }

    public JWKSet jwks() throws Exception { return JWKSet.parse(get("/oauth2/jwks").body()); }

    /** Signs in through the real login form (with its CSRF token). Returns the Location of the post-login redirect. */
    public Response login(String user, String password) throws Exception {
        Response page = get("/login");
        Matcher m = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"").matcher(page.body());
        if (!m.find()) throw new AssertionError("login page has no CSRF field");
        return post("/login", Map.of("username", user, "password", password, "_csrf", m.group(1)));
    }

    /** One authorization request. Follows the sign-in redirect chain when the browser has no session yet. */
    public Response authorize(String clientId, String redirectUri, String scope, String challenge, String method) throws Exception {
        StringBuilder q = new StringBuilder("/oauth2/authorize?response_type=code&client_id=" + enc(clientId) + "&redirect_uri=" + enc(redirectUri) + "&scope=" + enc(scope) + "&state=st&nonce=nn");
        if (challenge != null) q.append("&code_challenge=").append(enc(challenge));
        if (method != null) q.append("&code_challenge_method=").append(enc(method));
        return get(q.toString());
    }

    public static Map<String, String> query(String url) {
        Map<String, String> out = new LinkedHashMap<>();
        String q = URI.create(url).getRawQuery();
        if (q != null) for (String kv : q.split("&")) { String[] p = kv.split("=", 2); out.put(URLDecoder.decode(p[0], StandardCharsets.UTF_8), p.length > 1 ? URLDecoder.decode(p[1], StandardCharsets.UTF_8) : ""); }
        return out;
    }

    /** Browser-less sign-in then authorization: returns the final redirect to the application (code or error). */
    public String signInAndAuthorize(String user, String password, String clientId, String redirectUri, String scope, String challenge, String method) throws Exception {
        Response first = authorize(clientId, redirectUri, scope, challenge, method);      // unauthenticated: the server saves this request and sends us to /login
        if (first.location() != null && first.location().startsWith(redirectUri)) return first.location();   // refused before sign-in (invalid request)
        Response login = login(user, password);
        if (login.location() == null || login.location().contains("error")) throw new AssertionError("sign-in of " + user + " failed");
        Response again = get(login.location());                          // the saved authorization request
        if (again.location() == null) throw new AssertionError("authorization produced no redirect (status " + again.status() + ")");
        return again.location();
    }

    public Response token(Map<String, String> form, String... headers) throws Exception { return post("/oauth2/token", form, headers); }

    public Response redeem(String clientId, String redirectUri, String code, String verifier) throws Exception {
        Map<String, String> f = new LinkedHashMap<>();
        f.put("grant_type", "authorization_code"); f.put("client_id", clientId); f.put("redirect_uri", redirectUri); f.put("code", code);
        if (verifier != null) f.put("code_verifier", verifier);
        return token(f);
    }
}
