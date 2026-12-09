package com.shashank.unifiedauth.authserver.identity;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** Link from an upstream (issuer, subject) to exactly one local user (T028, FR-006). Email is never consulted. */
@Repository
public class FederatedIdentityRepository {

    private final JdbcClient jdbc;

    public FederatedIdentityRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<String> findUserId(String issuer, String subject) {
        return jdbc.sql("SELECT user_id FROM federated_identity WHERE issuer = ? AND subject = ?").params(issuer, subject).query(String.class).optional();
    }

    public void link(String issuer, String subject, String userId) {
        jdbc.sql("INSERT INTO federated_identity (issuer, subject, user_id, created_at) VALUES (?, ?, ?, ?)")
                .params(issuer, subject, userId, Timestamp.from(Instant.now())).update();
    }

    public void touch(String issuer, String subject) {
        jdbc.sql("UPDATE federated_identity SET last_login_at = ? WHERE issuer = ? AND subject = ?").params(Timestamp.from(Instant.now()), issuer, subject).update();
    }
}
