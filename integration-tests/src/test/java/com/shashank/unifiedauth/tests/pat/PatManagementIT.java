package com.shashank.unifiedauth.tests.pat;

import static com.shashank.unifiedauth.tests.pat.PatSupport.GW;
import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Gateway;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T110 and T111: management rules and scope escalation attempts, through the Gateway. */
@Tag("public")
class PatManagementIT {

    @Test
    void aPatCannotCreateListOrRevokePats() throws Exception {
        String alice = PatSupport.alice();
        String[] pat = PatSupport.create(alice, PatSupport.unique("mgmt"), "[\"project:read\"]", null);
        assertThat(GW.post("/api/pats", pat[0], "{\"name\":\"child\",\"scopes\":[\"project:read\"]}").status()).isEqualTo(403);
        assertThat(GW.get("/api/pats", pat[0]).status()).isEqualTo(403);
        assertThat(GW.call("DELETE", "/api/pats/" + pat[1], pat[0], null).status()).isEqualTo(403);
        assertThat(GW.get("/api/admin/pats", pat[0]).status()).isEqualTo(403);
        assertThat(GW.post("/api/pats", Gateway.machineToken(), "{\"name\":\"m\",\"scopes\":[\"report:read\"]}").status()).as("a machine cannot create PATs").isEqualTo(403);
        GW.call("DELETE", "/api/pats/" + pat[1], alice, null);
    }

    @Test
    void anotherUsersPatIsInvisibleAndNotRevocable() throws Exception {
        String alice = PatSupport.alice();
        String bob = Gateway.userToken("bob", "USER_BOB_PASSWORD", PatSupport.ALICE_SCOPES);
        String[] pat = PatSupport.create(alice, PatSupport.unique("private"), "[\"project:read\"]", null);
        assertThat(GW.call("DELETE", "/api/pats/" + pat[1], bob, null).status()).isEqualTo(404);
        assertThat(GW.get("/api/pats", bob).body()).doesNotContain(pat[1]);
        assertThat(GW.get("/api/projects", pat[0]).status()).as("still active").isEqualTo(200);
        GW.call("DELETE", "/api/pats/" + pat[1], alice, null);
    }

    @Test
    void creationIsRefusedForScopesBeyondTheTokenOrTheUser() throws Exception {
        String narrow = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read pat:manage");
        for (String bad : new String[] {"[\"project:write\"]", "[\"report:read\"]", "[\"project:read\",\"project:write\"]", "[\"pat:manage\"]", "[\"identity:admin\"]", "[\"report:system\"]", "[\"project:admin\"]"}) {
            assertThat(GW.post("/api/pats", narrow, "{\"name\":\"" + PatSupport.unique("bad") + "\",\"scopes\":" + bad + "}").status()).as(bad).isEqualTo(403);
        }
        String victor = Gateway.userToken("victor", "USER_VICTOR_PASSWORD", PatSupport.ALICE_SCOPES);
        assertThat(GW.post("/api/pats", victor, "{\"name\":\"" + PatSupport.unique("v") + "\",\"scopes\":[\"project:write\"]}").status()).as("a viewer cannot mint a write PAT").isEqualTo(403);
        assertThat(GW.post("/api/pats", victor, "{\"name\":\"" + PatSupport.unique("v") + "\",\"scopes\":[\"project:read\"]}").status()).isEqualTo(201);
        assertThat(GW.post("/api/pats", narrow, "{\"name\":\"" + PatSupport.unique("x") + "\",\"scopes\":[\"project:read\"],\"role\":\"ADMIN\"}").status()).as("unknown field").isEqualTo(400);
    }

    @Test
    void aRoleChangeRemovesAPatsScopeOnTheNextRequest() throws Exception {
        String bob = Gateway.userToken("bob", "USER_BOB_PASSWORD", PatSupport.ALICE_SCOPES);
        String carol = Gateway.userToken("carol", "USER_CAROL_PASSWORD", "openid pat:manage identity:admin");
        String bobId = "usr_00000000-0000-0000-0000-000000000002";
        String[] pat = PatSupport.create(bob, PatSupport.unique("rolechange"), "[\"project:read\",\"project:write\"]", null);
        try {
            assertThat(GW.post("/api/projects", pat[0], "{\"name\":\"before\"}").status()).isEqualTo(201);
            assertThat(GW.call("PUT", "/api/admin/users/" + bobId + "/roles", carol, "{\"roles\":[\"VIEWER\"]}").status()).isEqualTo(204);
            assertThat(GW.post("/api/projects", pat[0], "{\"name\":\"after\"}").status()).as("write is gone").isIn(401, 403);
            assertThat(GW.get("/api/projects", pat[0]).status()).as("read remains").isEqualTo(200);
        } finally {
            GW.call("PUT", "/api/admin/users/" + bobId + "/roles", carol, "{\"roles\":[\"USER\"]}");
        }
        assertThat(GW.post("/api/projects", pat[0], "{\"name\":\"restored\"}").status()).isEqualTo(201);
        GW.call("DELETE", "/api/pats/" + pat[1], bob, null);
    }

    @Test
    void theLastAdministratorIsProtected() throws Exception {
        String carol = Gateway.userToken("carol", "USER_CAROL_PASSWORD", "openid pat:manage identity:admin");
        String carolId = "usr_00000000-0000-0000-0000-000000000004";
        assertThat(GW.call("PUT", "/api/admin/users/" + carolId + "/roles", carol, "{\"roles\":[\"USER\"]}").status()).isEqualTo(409);
        assertThat(GW.post("/api/admin/users/" + carolId + "/disable", carol, null).status()).isEqualTo(409);
    }
}
