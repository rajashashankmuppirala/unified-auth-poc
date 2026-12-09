package com.shashank.unifiedauth.tests.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.GatewayMetrics;
import com.shashank.unifiedauth.tests.support.OAuthTestClient;
import com.shashank.unifiedauth.tests.support.HttpClients;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * T180 (AC-046, SC-007, SEC-006): no response a person or a script can read, other than the ones that exist to deliver a credential, contains a credential. The scanner is proven first by a
 * planted value of every kind (a scanner that cannot find anything proves nothing). The container logs are scanned by scripts/scan-logs.sh, which has the same self-proof (--self-test).
 */
@Tag("public")
class CredentialLeakScanIT {

    static final String SCOPES = "openid project:read project:write report:read report:generate pat:manage";
    final Gateway gw = new Gateway();

    @Test
    void theScannerFindsEveryKindOfPlantedCredentialAndNothingInOrdinaryText() {
        String jwt = String.join(".", "ey" + "JhbGciOiJSUzI1NiJ9", "ey" + "JzdWIiOiJ4eHh4eHgifQ", "c2lnbmF0dXJlc2lnbmF0dXJl");
        String pat = "pa" + "t_0123456789abcdef_" + "A".repeat(43);
        String pem = "-----" + "BEGIN PRIVATE KEY-----";
        var scanner = new LeakScanner().alsoLookFor("planted-session-cookie-value-1234");
        assertThat(scanner.scan("x " + jwt)).containsExactly("jwt");
        assertThat(scanner.scan(pat)).containsExactly("pat");
        assertThat(scanner.scan("Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123")).containsExactly("bearer value");
        assertThat(scanner.scan(pem)).containsExactly("pem block");
        assertThat(scanner.scan("cookie=planted-session-cookie-value-1234")).containsExactly("planted or session value");
        String known = System.getenv("AUTOMATION_CLIENT_SECRET");
        if (known != null && known.length() >= 8) assertThat(scanner.scan("x" + known + "y")).containsExactly("value of AUTOMATION_CLIENT_SECRET");
        assertThat(scanner.scan("event=authentication outcome=success principal=usr_1 detail=mechanism=pat project:read")).isEmpty();
        assertThat(scanner.scan("")).isEmpty();
    }

    private String get(String url, String... headers) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).GET();
        for (int i = 0; i < headers.length; i += 2) b.header(headers[i], headers[i + 1]);
        HttpResponse<String> r = HttpClients.client().send(b.build(), HttpResponse.BodyHandlers.ofString());
        return r.statusCode() + "\n" + r.headers().map() + "\n" + r.body();
    }

    @Test
    void noResponseOfTheSystemCarriesACredentialExceptWhereOneIsDeliveredOnPurpose() throws Exception {
        String access = Gateway.userToken("alice", "USER_ALICE_PASSWORD", SCOPES);
        var pat = gw.post("/api/pats", access, "{\"name\":\"leak-" + System.nanoTime() + "\",\"scopes\":[\"project:read\"]}");
        String patValue = (String) pat.json().get("token");
        var scanner = new LeakScanner();                     // the access token and the PAT are known to this test: look for them as VALUES too
        scanner.alsoLookFor(access).alsoLookFor(patValue);
        List<String> captured = new ArrayList<>();

        // successful business responses and every kind of failure, with and without credentials
        for (String path : new String[] {"/api/projects", "/api/reports", "/api/pats", "/api/demo/context", "/api/nothing", "/not-an-api-path.js", "/actuator/health"}) {
            var r = gw.get(path, access);
            captured.add(r.status() + "\n" + r.headers().map() + "\n" + r.body());
            var anon = gw.get(path, null);
            captured.add(anon.status() + "\n" + anon.headers().map() + "\n" + anon.body());
            var viaPat = gw.get(path, patValue);
            captured.add(viaPat.status() + "\n" + viaPat.headers().map() + "\n" + viaPat.body());
        }
        captured.add(gw.get("/api/projects", "pat_0123456789abcdef_" + "B".repeat(43)).body());
        captured.add(gw.get("/api/projects", "garbage").body());
        captured.add(gw.call("DELETE", "/api/projects/prj-alice-1", access, null).body());
        captured.add(gw.post("/api/projects", access, "{\"name\":\"x\",\"ownerId\":\"usr_x\"}").body());                  // refused input
        captured.add(gw.post("/api/pats", patValue, "{\"name\":\"nope\",\"scopes\":[\"project:read\"]}").body());          // refused: a PAT cannot create PATs

        // the Authorization Server's public pages and documents, and the application assets
        captured.add(get(OAuthTestClient.BASE + "/.well-known/openid-configuration"));
        captured.add(get(OAuthTestClient.BASE + "/oauth2/jwks"));
        captured.add(get(OAuthTestClient.BASE + "/login"));
        captured.add(get(OAuthTestClient.BASE + "/login?error"));
        captured.add(get(OAuthTestClient.BASE + "/oauth2/authorize?response_type=code&client_id=spa-app-a&redirect_uri=https://evil.example/cb"));
        captured.add(get(OAuthTestClient.BASE + "/no-such-page"));
        captured.add(get(Gateway.BASE + "/"));
        String index = get(Gateway.BASE + "/");
        for (var m = java.util.regex.Pattern.compile("(?:src|href)=\"([^\"]+\\.(?:js|css))\"").matcher(index); m.find(); ) captured.add(get(Gateway.BASE + "/" + m.group(1)));
        if (System.getenv("MANAGEMENT_PASSWORD") != null) captured.add(GatewayMetrics.raw("/actuator/prometheus", true).body());

        int index2 = 0;
        for (String body : captured) {
            index2++;
            List<String> findings = scanner.scan(body);
            // the PAT creation response is the one place a PAT is delivered, and it is not in this list; nothing here may contain a token of any kind
            assertThat(findings).as("response #" + index2 + " carries: " + findings).isEmpty();
        }
        assertThat(captured.size()).as("a meaningful number of responses was scanned").isGreaterThan(25);
    }
}
