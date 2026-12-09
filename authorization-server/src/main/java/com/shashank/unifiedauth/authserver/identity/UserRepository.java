package com.shashank.unifiedauth.authserver.identity;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/** Persistence for local users and their roles (T028). */
@Repository
public class UserRepository {

    private final JdbcClient jdbc;
    private final TransactionTemplate tx;

    /** The transaction is explicit so that atomicity does not depend on a Spring proxy being present. */
    public UserRepository(JdbcClient jdbc, PlatformTransactionManager transactionManager) {
        this.jdbc = jdbc;
        this.tx = new TransactionTemplate(transactionManager);
    }

    private static UserAccount map(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        return new UserAccount(rs.getString("id"), rs.getString("login_name"), rs.getString("display_name"), rs.getString("email"),
                rs.getString("password_hash"), rs.getBoolean("enabled"), rs.getTimestamp("created_at").toInstant());
    }

    public Optional<UserAccount> findById(String id) {
        return jdbc.sql("SELECT * FROM user_account WHERE id = ?").param(id).query(UserRepository::map).optional();
    }

    public Optional<UserAccount> findByLoginName(String loginName) {
        return jdbc.sql("SELECT * FROM user_account WHERE login_name = ?").param(loginName).query(UserRepository::map).optional();
    }

    public List<String> rolesOf(String userId) {
        return jdbc.sql("SELECT role FROM user_role WHERE user_id = ? ORDER BY role").param(userId).query(String.class).list();
    }

    public void insert(UserAccount user, Set<String> roles) {
        tx.executeWithoutResult(status -> doInsert(user, roles));
    }

    private void doInsert(UserAccount user, Set<String> roles) {
        jdbc.sql("INSERT INTO user_account (id, login_name, display_name, email, password_hash, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
                .params(user.id(), user.loginName(), user.displayName(), user.email(), user.passwordHash(), user.enabled(), Timestamp.from(user.createdAt()))
                .update();
        for (String role : roles) {
            jdbc.sql("INSERT INTO user_role (user_id, role) VALUES (?, ?)").params(user.id(), role).update();
        }
    }

    public void updatePasswordHash(String id, String passwordHash) {
        jdbc.sql("UPDATE user_account SET password_hash = ? WHERE id = ?").params(passwordHash, id).update();
    }

    public void setEnabled(String id, boolean enabled) {
        jdbc.sql("UPDATE user_account SET enabled = ? WHERE id = ?").params(enabled, id).update();
    }

    /** Replaces the roles in one transaction. Callers decide whether the change is allowed (see AdminUserService). */
    public void replaceRoles(String userId, Set<String> roles) {
        tx.executeWithoutResult(status -> {
            jdbc.sql("DELETE FROM user_role WHERE user_id = ?").param(userId).update();
            for (String role : roles) jdbc.sql("INSERT INTO user_role (user_id, role) VALUES (?, ?)").params(userId, role).update();
        });
    }

    /** enabled users that hold ADMIN */
    public int countEnabledAdmins() {
        return jdbc.sql("SELECT COUNT(DISTINCT r.user_id) FROM user_role r JOIN user_account u ON u.id = r.user_id WHERE r.role = 'ADMIN' AND u.enabled = TRUE").query(Integer.class).single();
    }

    public int count() {
        return jdbc.sql("SELECT COUNT(*) FROM user_account").query(Integer.class).single();
    }

    static Instant now() {
        return Instant.now();
    }
}
