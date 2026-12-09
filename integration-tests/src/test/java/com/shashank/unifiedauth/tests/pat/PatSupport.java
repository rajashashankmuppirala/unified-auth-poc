package com.shashank.unifiedauth.tests.pat;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Gateway;
import com.shashank.unifiedauth.tests.support.OAuthTestClient.Response;

/** PAT helpers over the Gateway. A PAT is always created through an interactive human token, exactly as a user would. */
final class PatSupport {
    static final Gateway GW = new Gateway();
    static final String ALICE_SCOPES = "openid project:read project:write report:read report:generate pat:manage";
    private PatSupport() { }

    static String alice() throws Exception { return Gateway.userToken("alice", "USER_ALICE_PASSWORD", ALICE_SCOPES); }

    /** @return {token, id} */
    static String[] create(String bearer, String name, String scopesJson, String expiresAt) throws Exception {
        String body = "{\"name\":\"" + name + "\",\"scopes\":" + scopesJson + (expiresAt == null ? "" : ",\"expiresAt\":\"" + expiresAt + "\"") + "}";
        Response r = GW.post("/api/pats", bearer, body);
        assertThat(r.status()).as(r.body()).isEqualTo(201);
        return new String[] {(String) r.json().get("token"), (String) r.json().get("id")};
    }

    static String unique(String base) { return base + "-" + Long.toString(System.nanoTime(), 36); }
}
