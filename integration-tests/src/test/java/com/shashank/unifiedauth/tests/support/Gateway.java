package com.shashank.unifiedauth.tests.support;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.LinkedHashMap;
import java.util.Map;
import com.shashank.unifiedauth.tests.support.OAuthTestClient.Response;

/** Calls through the Gateway over verified TLS (public runner). Never sets a cookie; the caller supplies exactly the headers under test. */
public final class Gateway {

    public static final String BASE = System.getenv().getOrDefault("GATEWAY_BASE", "https://app-a.uagp.test:8443");
    private final HttpClient http = Tls.client();

    /** the seeded users' identifiers (docs/architecture: seed data) */
    public static String userId(String login) {
        return "usr_00000000-0000-0000-0000-00000000000" + switch (login) { case "alice" -> 1; case "bob" -> 2; case "victor" -> 3; case "carol" -> 4; case "dana" -> 5; default -> throw new IllegalArgumentException(login); };
    }

    public Response call(String method, String path, String token, String body, String... headers) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(BASE + path));
        if (token != null) b.header("Authorization", "Bearer " + token);
        for (int i = 0; i < headers.length; i += 2) b.header(headers[i], headers[i + 1]);
        if (body != null) b.header("Content-Type", "application/json");
        b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        HttpResponse<String> r = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        return new Response(r.statusCode(), r.body(), r.headers());
    }

    public Response get(String path, String token, String... headers) throws Exception { return call("GET", path, token, null, headers); }
    public Response post(String path, String token, String body, String... headers) throws Exception { return call("POST", path, token, body, headers); }

    /** a user access token obtained through the real authorization-code flow with PKCE */
    public static String userToken(String user, String passwordEnv, String scope) throws Exception {
        OAuthTestClient c = new OAuthTestClient();
        String v = OAuthTestClient.verifier();
        String redirect = c.signInAndAuthorize(user, OAuthTestClient.env(passwordEnv), "spa-app-a", OAuthTestClient.APP_A_REDIRECT, scope, OAuthTestClient.challenge(v), "S256");
        var res = c.redeem("spa-app-a", OAuthTestClient.APP_A_REDIRECT, OAuthTestClient.query(redirect).get("code"), v);
        if (res.status() != 200) throw new AssertionError("could not obtain a token for " + user + " (status " + res.status() + ")");
        return (String) res.json().get("access_token");
    }

    public static String machineToken() throws Exception {
        Map<String, String> f = new LinkedHashMap<>(); f.put("grant_type", "client_credentials"); f.put("scope", "report:read");
        var res = new OAuthTestClient().token(f, "Authorization", OAuthTestClient.basic("external-automation-client", OAuthTestClient.env("AUTOMATION_CLIENT_SECRET")));
        if (res.status() != 200) throw new AssertionError("could not obtain a machine token");
        return (String) res.json().get("access_token");
    }
}
