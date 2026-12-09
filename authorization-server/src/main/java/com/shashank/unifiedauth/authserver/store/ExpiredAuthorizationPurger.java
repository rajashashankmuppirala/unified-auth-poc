package com.shashank.unifiedauth.authserver.store;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Deletes authorizations whose every token and code has expired; anything still usable is kept (T034). */
@Component
public class ExpiredAuthorizationPurger {

    private static final Logger log = LoggerFactory.getLogger(ExpiredAuthorizationPurger.class);
    private static final Timestamp NEVER = Timestamp.from(Instant.EPOCH);

    private static final String SQL = "DELETE FROM oauth2_authorization WHERE "
            + String.join(" AND ", java.util.stream.Stream.of("authorization_code", "access_token", "refresh_token", "oidc_id_token", "user_code", "device_code")
                    .map(c -> "COALESCE(" + c + "_expires_at, ?) < ?").toList());

    private final JdbcOperations jdbc;
    private final Clock clock;

    @Autowired
    public ExpiredAuthorizationPurger(JdbcOperations jdbc) {
        this(jdbc, Clock.systemUTC());
    }

    ExpiredAuthorizationPurger(JdbcOperations jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.clock = clock;
    }

    @Scheduled(fixedDelayString = "PT5M", initialDelayString = "PT1M")
    public int purge() {
        Timestamp now = Timestamp.from(clock.instant());
        Object[] args = new Object[12];
        for (int i = 0; i < 6; i++) { args[2 * i] = NEVER; args[2 * i + 1] = now; }
        int removed = jdbc.update(SQL, args);
        if (removed > 0) log.info("Purged {} expired authorizations", removed);
        return removed;
    }
}
