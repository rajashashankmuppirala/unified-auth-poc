package com.shashank.unifiedauth.projects;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.security.PlatformPrincipal;
import java.util.List;
import java.util.Set;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.annotation.DirtiesContext;

/** T065 and T069: repository rules, database constraints, access policy, and the idempotent seed. */
@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:svc-a-data;DB_CLOSE_DELAY=-1")
@Import(TestSupport.Keys.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class ProjectDataTest {

    @Autowired ProjectRepository repo;
    @Autowired SeedLoader seed;
    @Autowired JdbcClient jdbc;
    @Autowired DataSource dataSource;
    final ProjectAccessPolicy policy = new ProjectAccessPolicy();

    static PlatformPrincipal user(String id, String... roles) { return new PlatformPrincipal(id, PlatformPrincipal.Type.USER, "api-gateway", "api-gateway", Set.of(), List.of(roles), "service-a", "interactive", "oauth", "x", false); }
    static PlatformPrincipal machine() { return new PlatformPrincipal("external-automation-client", PlatformPrincipal.Type.MACHINE, "api-gateway", "api-gateway", Set.of(), List.of(), "service-a", "client_credentials", "oauth", "x", false); }

    @Test
    void theFixturesExistWithTheSeededOwners() {
        assertThat(repo.findById("prj-alice-1")).get().satisfies(p -> { assertThat(p.ownerId()).isEqualTo(TestSupport.ALICE); assertThat(p.visibility()).isEqualTo("PRIVATE"); });
        assertThat(repo.findById("prj-alice-2")).get().extracting(Project::visibility).isEqualTo("PUBLISHED");
        assertThat(repo.findById("prj-bob-1")).get().extracting(Project::ownerId).isEqualTo(TestSupport.BOB);
        assertThat(repo.findById("prj-carol-1")).get().extracting(Project::ownerId).isEqualTo(TestSupport.CAROL);
    }

    @Test
    void theSeedIsIdempotentAndNeverOverwritesLaterEdits() throws Exception {
        long before = jdbc.sql("SELECT COUNT(*) FROM project").query(Long.class).single();
        jdbc.sql("UPDATE project SET name = 'edited later' WHERE id = 'prj-alice-1'").update();
        seed.run(null); seed.run(null);                                                   // two more starts
        assertThat(jdbc.sql("SELECT COUNT(*) FROM project").query(Long.class).single()).isEqualTo(before);
        assertThat(repo.findById("prj-alice-1")).get().extracting(Project::name).isEqualTo("edited later");
    }

    @Test
    void databaseConstraintsRejectInvalidRows() {
        assertThatThrownBy(() -> jdbc.sql("INSERT INTO project (id, owner_id, name, visibility, status, version, created_at, updated_at) VALUES ('x1','u','n','SECRET','ACTIVE',0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)").update()).isInstanceOf(Exception.class);
        assertThatThrownBy(() -> jdbc.sql("INSERT INTO project (id, owner_id, name, visibility, status, version, created_at, updated_at) VALUES ('x2','u','n','PRIVATE','DELETED',0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)").update()).isInstanceOf(Exception.class);
        assertThatThrownBy(() -> jdbc.sql("INSERT INTO project (id, owner_id, name, visibility, status, version, created_at, updated_at) VALUES ('x3','u','  ','PRIVATE','ACTIVE',0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)").update()).isInstanceOf(Exception.class);
        assertThatThrownBy(() -> jdbc.sql("INSERT INTO project (id, owner_id, name, description, visibility, status, version, created_at, updated_at) VALUES ('x4','u','n','" + "d".repeat(2001) + "','PRIVATE','ACTIVE',0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)").update()).isInstanceOf(Exception.class);
    }

    @Test
    void updatesAreVersionedAndArchiveIsOneWay() {
        Project p = repo.insert(TestSupport.ALICE, "data", "d", "PRIVATE");
        assertThat(repo.update(p.id(), 0, "n2", "d", "PRIVATE")).isTrue();
        assertThat(repo.update(p.id(), 0, "n3", "d", "PRIVATE")).as("stale version").isFalse();
        assertThat(repo.archive(p.id())).isTrue();
        assertThat(repo.archive(p.id())).isFalse();
        assertThat(repo.update(p.id(), 2, "n4", "d", "PRIVATE")).as("archived is read-only").isFalse();
    }

    @Test
    void thePolicyAnswersVisibleEditableAdministrable() {
        Project priv = repo.findById("prj-alice-1").orElseThrow(), pub = repo.findById("prj-alice-2").orElseThrow();
        assertThat(policy.visible(user(TestSupport.ALICE), priv)).isTrue();
        assertThat(policy.visible(user(TestSupport.BOB), priv)).isFalse();
        assertThat(policy.visible(user(TestSupport.BOB), pub)).isTrue();
        assertThat(policy.visible(machine(), priv)).isFalse();
        assertThat(policy.visible(machine(), pub)).isTrue();
        assertThat(policy.editable(user(TestSupport.ALICE), pub)).isTrue();
        assertThat(policy.editable(user(TestSupport.BOB), pub)).isFalse();
        assertThat(policy.editable(machine(), pub)).isFalse();
        assertThat(policy.administrable(user(TestSupport.CAROL, "ADMIN"))).isTrue();
        assertThat(policy.administrable(user(TestSupport.ALICE, "USER"))).isFalse();
        assertThat(policy.administrable(machine())).isFalse();
    }
}
