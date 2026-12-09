package com.shashank.unifiedauth.tests.support;

import com.shashank.unifiedauth.tests.support.OAuthTestClient.Response;
import java.net.http.HttpClient;
import java.util.LinkedHashMap;
import java.util.Map;

/** RFC 8693 calls to the Authorization Server's PRIVATE listener, authenticating with workload client credentials (backend runners only). */
public final class Exchange {

    public static final String PRIVATE = System.getenv().getOrDefault("AUTH_PRIVATE_BASE", "http://auth.uagp.internal:9101");
    public static final String AT = "urn:ietf:params:oauth:token-type:access_token";
    public static final String GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";

    private Exchange() { }

    public static OAuthTestClient as(String clientId) {
        String secret = switch (clientId) {
            case "api-gateway" -> OAuthTestClient.env("GATEWAY_EXCHANGE_SECRET");
            case "service-a" -> OAuthTestClient.env("SERVICE_A_CLIENT_SECRET");
            default -> "unknown-client";
        };
        return new OAuthTestClient(HttpClients.client(), OAuthTestClient.basic(clientId, secret));
    }

    public static Response exchange(OAuthTestClient client, String clientId, String subjectToken, String audience, String scope) throws Exception {
        Map<String, String> f = new LinkedHashMap<>();
        f.put("grant_type", GRANT); f.put("client_id", clientId); f.put("subject_token", subjectToken); f.put("subject_token_type", AT); f.put("audience", audience);
        if (scope != null) f.put("scope", scope);
        return client.post(PRIVATE + "/oauth2/token", f);
    }

    /** a real internal token, exchanged exactly as the Gateway does it */
    public static String internalToken(String subjectToken, String audience, String scope) throws Exception {
        Response r = exchange(as("api-gateway"), "api-gateway", subjectToken, audience, scope);
        if (r.status() != 200) throw new AssertionError("exchange failed with status " + r.status() + ": " + r.json().get("error"));
        return (String) r.json().get("access_token");
    }

    public static String error(Response r) { return String.valueOf(r.json().get("error")); }

    public static HttpClient tomcatClient() { return HttpClients.client(); }
}
