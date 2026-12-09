package com.shashank.unifiedauth.tests.pat;

import static com.shashank.unifiedauth.tests.pat.PatSupport.GW;
import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Exchange;
import com.shashank.unifiedauth.tests.support.Gateway;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T112: a PAT and an OAuth token with equal scopes give equal outcomes on every route, and a PAT is useless at a service. */
@Tag("cross")
class PatOAuthParityIT {

    @Test
    void everyRouteGivesTheSameStatusForEqualScopes() throws Exception {
        String scopes = "openid project:read report:read pat:manage";
        String oauth = Gateway.userToken("alice", "USER_ALICE_PASSWORD", scopes);
        String[] pat = PatSupport.create(oauth, PatSupport.unique("parity"), "[\"project:read\",\"report:read\"]", null);
        String[][] calls = {{"GET", "/api/projects"}, {"GET", "/api/projects/prj-alice-1"}, {"GET", "/api/projects/prj-bob-1"}, {"GET", "/api/projects/prj-carol-1"}, {"GET", "/api/reports"},
                {"GET", "/api/reports/rpt-alice-1"}, {"GET", "/api/reports/rpt-bob-1"}, {"GET", "/api/demo/context"}, {"POST", "/api/projects"}, {"PUT", "/api/projects/prj-alice-1"},
                {"POST", "/api/reports/generate"}, {"POST", "/api/admin/projects/prj-alice-1/archive"}, {"POST", "/api/admin/reports/rpt-alice-1/purge"}, {"GET", "/api/admin/pats"},
                {"DELETE", "/api/admin/pats/x"}, {"GET", "/api/nothing"}};
        int compared = 0;
        for (String[] c : calls) {
            if (c[1].equals("/api/admin/pats") || c[1].equals("/api/admin/pats/x")) continue;                                // identity routes are jwt-only by design (covered elsewhere)
            String body = c[0].equals("GET") || c[0].equals("DELETE") ? null : "{}";
            int viaOauth = GW.call(c[0], c[1], oauth, body).status(), viaPat = GW.call(c[0], c[1], pat[0], body).status();
            assertThat(viaPat).as("%s %s", c[0], c[1]).isEqualTo(viaOauth);
            compared++;
        }
        assertThat(compared).isGreaterThan(10);
        GW.call("DELETE", "/api/pats/" + pat[1], oauth, null);
    }

    @Test
    void aPatPresentedDirectlyToAServiceIsRefused() throws Exception {
        String oauth = Gateway.userToken("alice", "USER_ALICE_PASSWORD", PatSupport.ALICE_SCOPES);
        String[] pat = PatSupport.create(oauth, PatSupport.unique("direct"), "[\"project:read\"]", null);
        var req = HttpRequest.newBuilder(URI.create("https://tomcat.uagp.internal:8443/service-a/api/projects")).header("Authorization", "Bearer " + pat[0]).GET().build();
        var r = Exchange.tomcatClient("api-gateway.p12").send(req, HttpResponse.BodyHandlers.ofString());
        assertThat(r.statusCode()).isEqualTo(401);
        assertThat(r.body()).doesNotContain(pat[0]);
        GW.call("DELETE", "/api/pats/" + pat[1], oauth, null);
    }
}
