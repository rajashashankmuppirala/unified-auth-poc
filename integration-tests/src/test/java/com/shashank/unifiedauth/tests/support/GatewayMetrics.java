package com.shashank.unifiedauth.tests.support;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/** Reads the Gateway's own metrics over the restricted management endpoint (operations credential from the environment; never printed). */
public final class GatewayMetrics {

    private GatewayMetrics() { }

    public static boolean cacheEnabled() { return "true".equals(System.getenv("UAGP_CACHE")); }

    private static String basic() { return "Basic " + Base64.getEncoder().encodeToString(("ops:" + OAuthTestClient.env("MANAGEMENT_PASSWORD")).getBytes()); }

    public static HttpResponse<String> raw(String path, boolean authenticated) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(Gateway.BASE + path)).GET();
        if (authenticated) b.header("Authorization", basic());
        return HttpClients.client().send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** the COUNT of a timer or counter with one tag, or 0 when it does not exist yet */
    @SuppressWarnings("unchecked")
    public static double count(String meter, String tag, String value) throws Exception {
        HttpResponse<String> r = raw("/actuator/metrics/" + meter + "?tag=" + tag + ":" + value, true);
        if (r.statusCode() == 404) return 0;
        if (r.statusCode() != 200) throw new AssertionError("metrics read failed: " + r.statusCode());
        Map<String, Object> json = com.nimbusds.jose.util.JSONObjectUtils.parse(r.body());
        for (Object m : (List<Object>) json.get("measurements")) {
            Map<String, Object> measurement = (Map<String, Object>) m;
            if ("COUNT".equals(measurement.get("statistic"))) return ((Number) measurement.get("value")).doubleValue();
        }
        return 0;
    }

    public static double cache(String result) throws Exception { return count("uagp.gateway.token.cache", "result", result); }

    public static double exchanges() throws Exception { return count("uagp.gateway.exchange", "outcome", "issued"); }
}
