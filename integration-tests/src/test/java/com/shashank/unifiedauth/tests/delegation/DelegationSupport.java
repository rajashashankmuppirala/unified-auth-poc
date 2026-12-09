package com.shashank.unifiedauth.tests.delegation;

import com.nimbusds.jwt.JWTClaimsSet;
import com.shashank.unifiedauth.tests.support.Exchange;
import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import com.shashank.unifiedauth.tests.support.OAuthTestClient.Response;
import com.shashank.unifiedauth.tests.support.TokenInspector;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.LinkedHashMap;
import java.util.Map;

/** Real tokens and real certificates for the service-to-service tests (Phase 5). Nothing here fabricates a token or relaxes a check. */
final class DelegationSupport {
    static final String TOMCAT = "https://tomcat.uagp.internal:8443";
    static final String USER_SCOPES = "openid project:read project:write report:read report:generate pat:manage";
    static final String FOR_A = "project:read project:write report:read report:generate";
    static final Gateway GW = new Gateway();

    private DelegationSupport() { }

    /** the token the Gateway obtains for Service A on a user's behalf, exactly as in production */
    static String internalForA(String external) throws Exception { return Exchange.internalToken(external, "service-a", FOR_A); }

    static OAuthTestClient serviceA() { return Exchange.as("service-a.p12"); }

    /** Service A's delegation request */
    static Response delegate(String internalA, String scope) throws Exception { return Exchange.exchange(serviceA(), "service-a", internalA, "service-b", scope); }

    static String delegatedToken(String internalA, String scope) throws Exception {
        Response r = delegate(internalA, scope);
        if (r.status() != 200) throw new AssertionError("delegation failed: " + r.status() + " " + r.json().get("error"));
        return (String) r.json().get("access_token");
    }

    static JWTClaimsSet claims(String token) throws Exception { return TokenInspector.of(token).verifiedWith(new OAuthTestClient().jwks()).claims(); }

    /** a request straight to a service, presenting the given workload certificate (the Tomcat port is reachable only on the backend network) */
    static HttpResponse<String> service(String p12, String method, String path, String token, String body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(TOMCAT + path));
        if (token != null) b.header("Authorization", "Bearer " + token);
        if (body != null) b.header("Content-Type", "application/json");
        b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        return Exchange.tomcatClient(p12).send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** a machine token for Service A's own work, requested on the private listener with its certificate */
    static Response machine(String scope) throws Exception {
        Map<String, String> f = new LinkedHashMap<>();
        f.put("grant_type", "client_credentials"); f.put("client_id", "service-a"); f.put("scope", scope);
        return serviceA().post(Exchange.PRIVATE + "/oauth2/token", f);
    }

    /** the Gateway's exchange of a PAT for Service A (the PAT has its own subject token type) */
    static String internalFromPat(String pat) throws Exception {
        Map<String, String> f = new LinkedHashMap<>();
        f.put("grant_type", Exchange.GRANT); f.put("client_id", "api-gateway"); f.put("subject_token", pat); f.put("subject_token_type", "urn:uagp:params:oauth:token-type:pat");
        f.put("audience", "service-a"); f.put("scope", FOR_A);
        Response r = Exchange.as("api-gateway.p12").post(Exchange.PRIVATE + "/oauth2/token", f);
        if (r.status() != 200) throw new AssertionError("PAT exchange failed: " + r.status() + " " + r.json().get("error"));
        return (String) r.json().get("access_token");
    }
}
