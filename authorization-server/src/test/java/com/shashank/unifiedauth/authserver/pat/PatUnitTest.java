package com.shashank.unifiedauth.authserver.pat;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.authserver.identity.RepositoryTestSupport;
import com.shashank.unifiedauth.authserver.identity.UserAccount;
import com.shashank.unifiedauth.authserver.identity.UserRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabase;

/** T097 to T100: status derivation, format, hashing, repository rules, and the service's creation and validation rules (injected clock). */
class PatUnitTest {

    static final Instant T0 = Instant.parse("2026-12-09T12:00:00Z");
    static final String KEY = "test-only-pat-hash-key-0123456789abcdef0123";
    static final Set<String> CARRIED = Set.of("pat:manage", "project:read", "project:write", "report:read");

    EmbeddedDatabase db; UserRepository users; PatRepository repo; PatService service; MutableClock clock;

    static class MutableClock extends Clock {
        Instant now = T0;
        public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        public Clock withZone(java.time.ZoneId z) { return this; }
        public Instant instant() { return now; }
    }

    @BeforeEach
    void setUp() {
        db = RepositoryTestSupport.newDatabase();
        var jdbc = RepositoryTestSupport.client(db);
        users = new UserRepository(jdbc, new DataSourceTransactionManager(db));
        users.insert(new UserAccount("usr_a", "alice", "Alice", null, "{noop}x", true, T0), Set.of("USER"));
        users.insert(new UserAccount("usr_v", "victor", "Victor", null, "{noop}x", true, T0), Set.of("VIEWER"));
        users.insert(new UserAccount("usr_b", "bob", "Bob", null, "{noop}x", true, T0), Set.of("USER"));
        repo = new PatRepository(jdbc);
        var props = new PatHasher.Properties(KEY, null, null);
        clock = new MutableClock();
        service = new PatService(repo, new PatHasher(props), users, props, clock);
    }

    @AfterEach void tearDown() { db.shutdown(); }

    @Test
    void statusIsDerivedAndBothTerminalStatesArePermanent() {
        var active = new PersonalAccessToken("p", "u", "n", "0123456789abcdef", List.of("project:read"), null, T0, T0.plusSeconds(60), null, null, null);
        assertThat(active.status(T0)).isEqualTo(PatStatus.ACTIVE);
        assertThat(active.status(T0.plusSeconds(59))).isEqualTo(PatStatus.ACTIVE);
        assertThat(active.status(T0.plusSeconds(60))).as("at the expiry instant").isEqualTo(PatStatus.EXPIRED);
        var revoked = new PersonalAccessToken("p", "u", "n", "0123456789abcdef", List.of("project:read"), null, T0, T0.plusSeconds(60), null, T0.plusSeconds(5), "u");
        assertThat(revoked.status(T0)).isEqualTo(PatStatus.REVOKED);
        assertThat(revoked.status(T0.plusSeconds(500))).as("revoked after expiry stays REVOKED").isEqualTo(PatStatus.REVOKED);
    }

    @Test
    void generatedTokensMatchTheFormatAndAreUnique() {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 2000; i++) {
            var g = PatCodec.generate();
            assertThat(g.token()).matches("^pat_[0-9a-f]{16}_[A-Za-z0-9_-]{43}$");
            assertThat(PatCodec.lookupId(g.token())).contains(g.lookupId());
            assertThat(seen.add(g.token())).isTrue();
        }
        for (String bad : new String[] {null, "", "pat_", "pat_0123456789abcdef_short", "pat_0123456789ABCDEF_" + "A".repeat(43), "xat_0123456789abcdef_" + "A".repeat(43), "pat_0123456789abcdef_" + "A".repeat(44), "pat_0123456789abcdef_" + "A".repeat(42) + "!"}) {
            assertThat(PatCodec.lookupId(bad)).as("%s", bad).isEmpty();
        }
    }

    @Test
    void theHashDependsOnTheKeyVersionTheTokenAndNeverEqualsTheToken() {
        var h = new PatHasher(new PatHasher.Properties(KEY, null, null));
        var other = new PatHasher(new PatHasher.Properties(KEY.replace('a', 'b'), null, null));
        String t = PatCodec.generate().token();
        assertThat(h.hash(1, t)).hasSize(32).isEqualTo(h.hash(1, t)).isNotEqualTo(other.hash(1, t)).isNotEqualTo(h.hash(1, PatCodec.generate().token()));
        assertThat(h.matches(h.hash(1, t), 1, t)).isTrue();
        assertThat(h.matches(h.hash(1, t), 1, t + "x")).isFalse();
        assertThatThrownBy(() -> h.hash(2, t)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new PatHasher(new PatHasher.Properties("short", null, null))).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new PatHasher(new PatHasher.Properties(null, null, null))).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void creationIsAllOrNothingAndBoundedByTheTokenAndThePermissions() {
        var ok = service.create("usr_a", "ci", Set.of("project:read", "report:read"), CARRIED, null);
        assertThat(ok.pat().scopes()).containsExactly("project:read", "report:read");
        assertThat(ok.pat().expiresAt()).isEqualTo(T0.plus(Duration.ofDays(30)));
        assertThat(ok.token()).matches(PatCodec.FORMAT.pattern());
        for (Set<String> bad : List.of(Set.of("project:read", "project:admin"), Set.of("report:generate"), Set.of("pat:manage"), Set.of("identity:admin"), Set.of("report:system"), Set.of("openid"))) {
            assertThatThrownBy(() -> service.create("usr_a", "n" + bad, bad, CARRIED, null)).as("%s", bad).isInstanceOfSatisfying(PatException.class, e -> assertThat(e.status()).isEqualTo(HttpStatus.FORBIDDEN));
        }
        assertThat(service.listOwn("usr_a")).as("nothing was created by the refusals").hasSize(1);
        assertThatThrownBy(() -> service.create("usr_v", "w", Set.of("project:write"), CARRIED, null)).as("a viewer's permissions bound the PAT").isInstanceOfSatisfying(PatException.class, e -> assertThat(e.status()).isEqualTo(HttpStatus.FORBIDDEN));
        assertThat(service.create("usr_v", "r", Set.of("project:read"), CARRIED, null).pat().scopes()).containsExactly("project:read");
    }

    @Test
    void lifetimeAndNameRules() {
        assertThat(service.create("usr_a", "max", Set.of("project:read"), CARRIED, T0.plus(Duration.ofDays(90))).pat().expiresAt()).isEqualTo(T0.plus(Duration.ofDays(90)));
        for (Instant bad : new Instant[] {T0, T0.minusSeconds(1), T0.plus(Duration.ofDays(90)).plusSeconds(1)}) {
            assertThatThrownBy(() -> service.create("usr_a", "n" + bad, Set.of("project:read"), CARRIED, bad)).isInstanceOfSatisfying(PatException.class, e -> assertThat(e.status()).isEqualTo(HttpStatus.BAD_REQUEST));
        }
        for (String bad : new String[] {"", "  ", "x".repeat(81), null}) assertThatThrownBy(() -> service.create("usr_a", bad, Set.of("project:read"), CARRIED, null)).isInstanceOf(PatException.class);
        service.create("usr_a", "dup", Set.of("project:read"), CARRIED, null);
        assertThatThrownBy(() -> service.create("usr_a", "dup", Set.of("project:read"), CARRIED, null)).isInstanceOfSatisfying(PatException.class, e -> assertThat(e.status()).isEqualTo(HttpStatus.CONFLICT));
        service.create("usr_b", "dup", Set.of("project:read"), CARRIED, null);               // unique per user
        var first = service.listOwn("usr_a").stream().filter(p -> p.name().equals("dup")).findFirst().orElseThrow();   // created_at ties under a fixed clock, so never rely on order
        service.revokeOwn("usr_a", first.id());
        service.create("usr_a", "dup", Set.of("project:read"), CARRIED, null);               // free again once revoked
    }

    @Test
    void validationFollowsStatusOwnerAndCurrentPermissions() {
        var c = service.create("usr_a", "v", Set.of("project:read", "project:write"), CARRIED, T0.plusSeconds(100));
        assertThat(service.validate(c.token())).isPresent().get().satisfies(v -> assertThat(v.effectiveScopes()).containsExactly("project:read", "project:write"));
        users.replaceRoles("usr_a", Set.of("VIEWER"));
        assertThat(service.validate(c.token())).get().satisfies(v -> assertThat(v.effectiveScopes()).as("write was removed from the role").containsExactly("project:read"));
        users.replaceRoles("usr_a", Set.of("USER"));
        users.setEnabled("usr_a", false);
        assertThat(service.validate(c.token())).as("a disabled owner").isEmpty();
        users.setEnabled("usr_a", true);
        assertThat(service.validate(c.token())).isPresent();
        clock.now = T0.plusSeconds(100);
        assertThat(service.validate(c.token())).as("expired").isEmpty();
        var c2 = service.create("usr_b", "r", Set.of("project:read"), CARRIED, null);
        assertThat(service.revokeOwn("usr_b", c2.pat().id())).isTrue();
        assertThat(service.validate(c2.token())).as("revoked").isEmpty();
    }

    @Test
    void unknownMalformedAndAlteredTokensAreAllJustEmpty() {
        var c = service.create("usr_a", "x", Set.of("project:read"), CARRIED, null);
        String altered = c.token().substring(0, c.token().length() - 1) + (c.token().endsWith("A") ? "B" : "A");
        for (String bad : new String[] {altered, PatCodec.generate().token(), "pat_" + c.pat().lookupId() + "_" + "A".repeat(43), "garbage", "", null}) assertThat(service.validate(bad)).as("%s", bad).isEmpty();
    }

    @Test
    void revokeIsIdempotentKeepsTheFirstTimestampAndRespectsOwnership() {
        var c = service.create("usr_a", "rv", Set.of("project:read"), CARRIED, null);
        String id = c.pat().id();
        assertThat(service.revokeOwn("usr_b", id)).as("another user's token looks absent").isFalse();
        assertThat(service.revokeOwn("usr_a", id)).isTrue();
        Instant first = repo.findById(id).orElseThrow().revokedAt();
        clock.now = T0.plusSeconds(500);
        assertThat(service.revokeOwn("usr_a", id)).isTrue();
        assertThat(repo.findById(id).orElseThrow().revokedAt()).isEqualTo(first);
        assertThat(repo.revoke(id, "usr_a", clock.now)).as("a second conditional update changes nothing").isFalse();
        assertThat(service.revokeAny("usr_admin", "patid_missing")).isFalse();
    }

    @Test
    void lastUsedIsUpdatedAtMostOncePerWindow() {
        var c = service.create("usr_a", "lu", Set.of("project:read"), CARRIED, null);
        String id = c.pat().id();
        assertThat(repo.findById(id).orElseThrow().lastUsedAt()).isNull();
        service.validate(c.token());
        Instant first = repo.findById(id).orElseThrow().lastUsedAt();
        assertThat(first).isEqualTo(T0);
        clock.now = T0.plusSeconds(30); service.validate(c.token());
        assertThat(repo.findById(id).orElseThrow().lastUsedAt()).as("inside the window").isEqualTo(first);
        clock.now = T0.plusSeconds(61); service.validate(c.token());
        assertThat(repo.findById(id).orElseThrow().lastUsedAt()).isEqualTo(T0.plusSeconds(61));
    }

    @Test
    void theDatabaseEnforcesWhatItCanAndStoresNoSecret() {
        var jdbc = RepositoryTestSupport.client(db);
        String insert = "INSERT INTO personal_access_token (id, user_id, name, lookup_id, secret_hash, hash_version, scopes, created_at, expires_at) VALUES ";
        assertThatThrownBy(() -> jdbc.sql(insert + "('p1','usr_a','n','aaaaaaaaaaaaaaaa',X'00',1,' ',TIMESTAMP '2026-12-09 12:00:00',TIMESTAMP '2026-12-10 12:00:00')").update()).as("empty scopes").isInstanceOf(Exception.class);
        assertThatThrownBy(() -> jdbc.sql(insert + "('p2','usr_a','n','bbbbbbbbbbbbbbbb',X'00',1,'project:read',TIMESTAMP '2026-12-09 12:00:00',TIMESTAMP '2027-12-09 12:00:00')").update()).as("expiry beyond 90 days").isInstanceOf(Exception.class);
        assertThatThrownBy(() -> jdbc.sql(insert + "('p3','usr_zzz','n','cccccccccccccccc',X'00',1,'project:read',TIMESTAMP '2026-12-09 12:00:00',TIMESTAMP '2026-12-10 12:00:00')").update()).as("unknown owner").isInstanceOf(Exception.class);
        var c = service.create("usr_a", "stored", Set.of("project:read"), CARRIED, null);
        String dump = String.join("|", jdbc.sql("SELECT id, name, lookup_id, scopes FROM personal_access_token").query((rs, n) -> rs.getString(1) + rs.getString(2) + rs.getString(3) + rs.getString(4)).list());
        assertThat(dump).doesNotContain(c.token()).doesNotContain(c.token().substring(21));
    }
}
