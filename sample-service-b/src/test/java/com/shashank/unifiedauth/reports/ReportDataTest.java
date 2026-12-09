package com.shashank.unifiedauth.reports;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.security.PlatformPrincipal;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.annotation.DirtiesContext;

/** T066 and T070 */
@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:svc-b-data;DB_CLOSE_DELAY=-1")
@Import(TestSupport.Keys.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class ReportDataTest {

    @Autowired ReportRepository repo;
    @Autowired SeedLoader seed;
    @Autowired JdbcClient jdbc;
    final ReportAccessPolicy policy = new ReportAccessPolicy();

    static PlatformPrincipal user(String id, String... roles) { return new PlatformPrincipal(id, PlatformPrincipal.Type.USER, "api-gateway", "api-gateway", Set.of(), List.of(roles), "service-b", "interactive", "oauth", "x", false); }
    static PlatformPrincipal machine() { return new PlatformPrincipal("external-automation-client", PlatformPrincipal.Type.MACHINE, "api-gateway", "api-gateway", Set.of(), List.of(), "service-b", "client_credentials", "oauth", "x", false); }

    @Test
    void fixturesReferenceProjectsByValueWithTheSeededOwners() {
        assertThat(repo.findById("rpt-alice-1")).get().satisfies(r -> { assertThat(r.ownerId()).isEqualTo(TestSupport.ALICE); assertThat(r.projectId()).isEqualTo("prj-alice-1"); assertThat(r.visibility()).isEqualTo("PRIVATE"); });
        assertThat(repo.findById("rpt-alice-2")).get().extracting(Report::visibility).isEqualTo("PUBLISHED");
        assertThat(repo.findById("rpt-bob-1")).get().extracting(Report::ownerId).isEqualTo(TestSupport.BOB);
        assertThat(repo.findById("rpt-carol-1")).get().extracting(Report::visibility).isEqualTo("PUBLISHED");
    }

    @Test
    void theSeedIsIdempotentAndKeepsLaterEdits() throws Exception {
        long before = jdbc.sql("SELECT COUNT(*) FROM report").query(Long.class).single();
        jdbc.sql("UPDATE report SET title = 'edited later' WHERE id = 'rpt-bob-1'").update();
        seed.run(null); seed.run(null);
        assertThat(jdbc.sql("SELECT COUNT(*) FROM report").query(Long.class).single()).isEqualTo(before);
        assertThat(repo.findById("rpt-bob-1")).get().extracting(Report::title).isEqualTo("edited later");
    }

    @Test
    void lengthAndValueLimitsAreEnforcedByTheDatabase() {
        String base = "INSERT INTO report (id, owner_id, title, content, visibility, created_at) VALUES ";
        assertThatThrownBy(() -> jdbc.sql(base + "('y1','u','" + "t".repeat(161) + "','c','PRIVATE',CURRENT_TIMESTAMP)").update()).isInstanceOf(Exception.class);
        assertThatThrownBy(() -> jdbc.sql(base + "('y2','u','t','" + "c".repeat(4001) + "','PRIVATE',CURRENT_TIMESTAMP)").update()).isInstanceOf(Exception.class);
        assertThatThrownBy(() -> jdbc.sql(base + "('y3','u','t','c','SECRET',CURRENT_TIMESTAMP)").update()).isInstanceOf(Exception.class);
        assertThatThrownBy(() -> jdbc.sql(base + "('y4','u',' ','c','PRIVATE',CURRENT_TIMESTAMP)").update()).isInstanceOf(Exception.class);
    }

    @Test
    void machinesSeeOnlyPublishedAndUsersTheirOwnToo() {
        Report priv = repo.findById("rpt-alice-1").orElseThrow(), pub = repo.findById("rpt-alice-2").orElseThrow();
        assertThat(policy.visible(machine(), priv)).isFalse();
        assertThat(policy.visible(machine(), pub)).isTrue();
        assertThat(policy.visible(user(TestSupport.ALICE), priv)).isTrue();
        assertThat(policy.visible(user(TestSupport.BOB), priv)).isFalse();
        assertThat(policy.administrable(user(TestSupport.CAROL, "ADMIN"))).isTrue();
        assertThat(policy.administrable(machine())).isFalse();
    }
}
