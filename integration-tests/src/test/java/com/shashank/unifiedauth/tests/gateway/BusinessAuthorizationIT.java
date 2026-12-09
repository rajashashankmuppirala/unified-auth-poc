package com.shashank.unifiedauth.tests.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.tests.support.Gateway;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** T087 (flow 8 and unauthorized resource access): ownership, 404 versus 403, administrator-only operations, viewer read-only. */
@Tag("public")
class BusinessAuthorizationIT {

    final Gateway gw = new Gateway();
    static final String WRITE = "openid project:read project:write report:read report:generate";

    @Test
    void anotherUsersPrivateProjectIsInvisibleAndAPublishedOneIsNotWritable() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", WRITE);
        assertThat(gw.get("/api/projects/prj-bob-1", alice).status()).isEqualTo(404);
        assertThat(gw.get("/api/projects/prj-carol-1", alice).status()).isEqualTo(200);
        assertThat(gw.call("PUT", "/api/projects/prj-carol-1", alice, "{\"name\":\"hijack\",\"version\":0}").status()).as("visible but not owned").isEqualTo(403);
        assertThat(gw.call("PUT", "/api/projects/prj-bob-1", alice, "{\"name\":\"hijack\",\"version\":0}").status()).isEqualTo(404);
    }

    @Test
    void aViewerCanReadButNeverWrite() throws Exception {
        String victor = Gateway.userToken("victor", "USER_VICTOR_PASSWORD", WRITE);       // asks for write scopes, is issued only the viewer's
        assertThat(gw.get("/api/projects", victor).status()).isEqualTo(200);
        var write = gw.post("/api/projects", victor, "{\"name\":\"v\"}");
        assertThat(write.status()).isEqualTo(403);
        assertThat(write.headers().firstValue("WWW-Authenticate").orElse("")).contains("insufficient_scope");
        assertThat(gw.post("/api/reports/generate", victor, "{\"title\":\"v\"}").status()).isEqualTo(403);
    }

    @Test
    void theOwnerIsAlwaysTheTokenSubjectAndInjectedFieldsAreRefused() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", WRITE);
        var created = gw.post("/api/projects", alice, "{\"name\":\"IT project\"}");
        assertThat(created.status()).as(created.body()).isEqualTo(201);
        assertThat(created.json().get("ownerId")).isEqualTo("usr_00000000-0000-0000-0000-000000000001");
        assertThat(gw.post("/api/projects", alice, "{\"name\":\"x\",\"ownerId\":\"usr_00000000-0000-0000-0000-000000000002\"}").status()).isEqualTo(400);
    }

    @Test
    void archiveNeedsTheAdministratorRoleAndScope() throws Exception {
        String alice = Gateway.userToken("alice", "USER_ALICE_PASSWORD", "openid project:read project:write project:admin");
        assertThat(gw.post("/api/admin/projects/prj-alice-2/archive", alice, null).status()).as("a user asking for project:admin is not issued it").isEqualTo(403);
        String carol = Gateway.userToken("carol", "USER_CAROL_PASSWORD", "openid project:read project:write project:admin");
        String id = (String) gw.post("/api/projects", carol, "{\"name\":\"to archive\"}").json().get("id");
        var archived = gw.post("/api/admin/projects/" + id + "/archive", carol, null);
        assertThat(archived.status()).as(archived.body()).isEqualTo(200);
        assertThat(archived.json().get("status")).isEqualTo("ARCHIVED");
        assertThat(gw.post("/api/admin/projects/" + id + "/archive", carol, null).status()).isEqualTo(409);
    }
}
