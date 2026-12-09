package com.shashank.unifiedauth.authserver.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabase;

/** T028: schema constraints from data-model.md hold on H2. */
class UserRepositoryTest {

    EmbeddedDatabase db;
    UserRepository users;

    @BeforeEach
    void setUp() {
        db = RepositoryTestSupport.newDatabase();
        users = new UserRepository(RepositoryTestSupport.client(db), new org.springframework.jdbc.datasource.DataSourceTransactionManager(db));
    }

    @AfterEach
    void tearDown() {
        db.shutdown();
    }

    private static UserAccount user(String id, String login, String email) {
        return new UserAccount(id, login, "Display " + id, email, "{bcrypt}x", true, Instant.now());
    }

    @Test
    void schemaIsIdempotentOnAFileBackedDatabaseRestart() {
        // The same script applied twice (as on every start) must not fail.
        new org.springframework.jdbc.datasource.init.ResourceDatabasePopulator(new org.springframework.core.io.ClassPathResource("schema.sql")).execute(db);
    }

    @Test
    void insertsAndFindsAUserWithRoles() {
        users.insert(user("usr_1", "alice", "a@example.test"), Set.of("USER"));
        assertThat(users.findByLoginName("alice")).isPresent();
        assertThat(users.findById("usr_1").orElseThrow().displayName()).isEqualTo("Display usr_1");
        assertThat(users.rolesOf("usr_1")).containsExactly("USER");
    }

    @Test
    void emailIsNotUnique() {
        users.insert(user("usr_1", "alice", "same@example.test"), Set.of("USER"));
        users.insert(user("usr_2", "bob", "same@example.test"), Set.of("USER"));
        assertThat(users.count()).isEqualTo(2);
    }

    @Test
    void loginNameIsUniqueButMayBeNullForFederatedUsers() {
        users.insert(user("usr_1", "alice", null), Set.of("USER"));
        assertThatThrownBy(() -> users.insert(user("usr_2", "alice", null), Set.of("USER"))).isInstanceOf(DataIntegrityViolationException.class);
        users.insert(user("usr_3", null, "f1@example.test"), Set.of("VIEWER"));
        users.insert(user("usr_4", null, "f2@example.test"), Set.of("VIEWER"));
        assertThat(users.count()).isEqualTo(3);
    }

    @Test
    void roleAcceptsOnlyUserViewerAdmin() {
        users.insert(user("usr_1", "alice", null), Set.of("USER", "ADMIN"));
        assertThatThrownBy(() -> users.insert(user("usr_2", "bob", null), Set.of("SUPERUSER"))).isInstanceOf(DataIntegrityViolationException.class);
        assertThat(users.findById("usr_2")).as("failed insert is rolled back as a whole").isEmpty();
    }

    @Test
    void displayNameIsRequired() {
        UserAccount noName = new UserAccount("usr_1", "alice", null, null, null, true, Instant.now());
        assertThatThrownBy(() -> users.insert(noName, Set.of("USER"))).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void idLongerThanFortyCharactersIsRejected() {
        assertThatThrownBy(() -> users.insert(user("usr_" + "x".repeat(40), "alice", null), Set.of("USER"))).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void disablingAUserIsPersisted() {
        users.insert(user("usr_1", "alice", null), Set.of("USER"));
        users.setEnabled("usr_1", false);
        assertThat(users.findById("usr_1").orElseThrow().enabled()).isFalse();
    }
}
