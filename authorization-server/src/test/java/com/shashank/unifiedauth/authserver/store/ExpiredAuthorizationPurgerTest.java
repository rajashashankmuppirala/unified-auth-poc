package com.shashank.unifiedauth.authserver.store;

import static org.assertj.core.api.Assertions.assertThat;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabase;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseBuilder;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseType;

class ExpiredAuthorizationPurgerTest {

    static final Instant NOW = Instant.parse("2026-12-09T12:00:00Z");
    EmbeddedDatabase db; JdbcTemplate jdbc; ExpiredAuthorizationPurger purger;

    @BeforeEach
    void setUp() {
        db = new EmbeddedDatabaseBuilder().setType(EmbeddedDatabaseType.H2).generateUniqueName(true).addScript("schema.sql").build();
        jdbc = new JdbcTemplate(db);
        purger = new ExpiredAuthorizationPurger(jdbc, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @AfterEach
    void tearDown() { db.shutdown(); }

    private void row(String id, Duration code, Duration access, Duration refresh) {
        jdbc.update("INSERT INTO oauth2_authorization (id, registered_client_id, principal_name, authorization_grant_type, authorization_code_expires_at, access_token_expires_at, refresh_token_expires_at) VALUES (?,?,?,?,?,?,?)",
                id, "c", "usr_1", "authorization_code", ts(code), ts(access), ts(refresh));
    }

    private static Timestamp ts(Duration offsetFromNow) {
        return offsetFromNow == null ? null : Timestamp.from(NOW.plus(offsetFromNow));
    }

    private int count() { return jdbc.queryForObject("SELECT COUNT(*) FROM oauth2_authorization", Integer.class); }

    @Test
    void removesOnlyAuthorizationsWhoseEveryTokenHasExpired() {
        row("all-expired", Duration.ofMinutes(-30), Duration.ofMinutes(-10), Duration.ofMinutes(-5));
        row("only-code-expired", Duration.ofMinutes(-30), null, null);
        row("access-active", Duration.ofMinutes(-30), Duration.ofMinutes(4), null);
        row("refresh-active", Duration.ofMinutes(-30), Duration.ofMinutes(-10), Duration.ofMinutes(20));
        row("code-still-valid", Duration.ofSeconds(30), null, null);
        assertThat(purger.purge()).isEqualTo(2);
        assertThat(jdbc.queryForList("SELECT id FROM oauth2_authorization ORDER BY id", String.class)).containsExactly("access-active", "code-still-valid", "refresh-active");
    }

    @Test
    void purgeIsIdempotentAndLeavesAnEmptyTableAlone() {
        assertThat(purger.purge()).isZero();
        row("all-expired", Duration.ofMinutes(-30), Duration.ofMinutes(-10), null);
        assertThat(purger.purge()).isEqualTo(1);
        assertThat(purger.purge()).isZero();
        assertThat(count()).isZero();
    }
}
