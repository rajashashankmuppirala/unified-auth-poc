package com.shashank.unifiedauth.authserver.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabase;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;

class SeedDataLoaderTest {

    EmbeddedDatabase db; UserRepository users; PasswordEncoder encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();
    MockEnvironment env;

    @BeforeEach
    void setUp() {
        db = RepositoryTestSupport.newDatabase();
        users = new UserRepository(RepositoryTestSupport.client(db), new DataSourceTransactionManager(db));
        env = new MockEnvironment();
        for (String n : List.of("ALICE", "BOB", "VICTOR", "CAROL", "DANA")) env.setProperty("USER_" + n + "_PASSWORD", "test-only-" + n.toLowerCase());
    }

    @AfterEach
    void tearDown() { db.shutdown(); }

    private List<Map<String, Object>> dump() {
        return RepositoryTestSupport.client(db).sql("SELECT u.id, u.login_name, u.display_name, u.email, u.password_hash, u.enabled, u.created_at, "
                + "(SELECT LISTAGG(role, ',') WITHIN GROUP (ORDER BY role) FROM user_role r WHERE r.user_id = u.id) roles FROM user_account u ORDER BY u.id").query().listOfRows();
    }

    @Test
    void twoStartsProduceIdenticalRows() throws Exception {
        SeedDataLoader loader = new SeedDataLoader(users, encoder, env);
        loader.load();
        List<Map<String, Object>> first = dump();
        loader.load();
        assertThat(dump()).isEqualTo(first);
        assertThat(first).hasSize(5);
    }

    @Test
    void identifiersAreUsrPlusUuidAndStable() throws Exception {
        new SeedDataLoader(users, encoder, env).load();
        for (Map<String, Object> row : dump()) {
            assertThat((String) row.get("ID")).matches("usr_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
        }
        assertThat(users.findByLoginName("alice").orElseThrow().id()).isEqualTo("usr_00000000-0000-0000-0000-000000000001");
    }

    @Test
    void passwordsAreHashedAndMatchTheConfiguredValue() throws Exception {
        new SeedDataLoader(users, encoder, env).load();
        UserAccount alice = users.findByLoginName("alice").orElseThrow();
        assertThat(alice.passwordHash()).startsWith("{bcrypt}").doesNotContain("test-only-alice");
        assertThat(encoder.matches("test-only-alice", alice.passwordHash())).isTrue();
        assertThat(encoder.matches("wrong", alice.passwordHash())).isFalse();
    }

    @Test
    void rolesAndStateMatchTheSeedDefinition() throws Exception {
        new SeedDataLoader(users, encoder, env).load();
        assertThat(users.rolesOf("usr_00000000-0000-0000-0000-000000000003")).containsExactly("VIEWER");
        assertThat(users.rolesOf("usr_00000000-0000-0000-0000-000000000004")).containsExactly("ADMIN");
        assertThat(users.findByLoginName("dana").orElseThrow().enabled()).isFalse();
        assertThat(users.findByLoginName("alice").orElseThrow().enabled()).isTrue();
    }

    @Test
    void aChangedConfiguredPasswordReplacesOnlyTheHash() throws Exception {
        SeedDataLoader loader = new SeedDataLoader(users, encoder, env);
        loader.load();
        String before = users.findByLoginName("bob").orElseThrow().passwordHash();
        env.setProperty("USER_BOB_PASSWORD", "test-only-rotated");
        loader.load();
        UserAccount bob = users.findByLoginName("bob").orElseThrow();
        assertThat(bob.passwordHash()).isNotEqualTo(before);
        assertThat(encoder.matches("test-only-rotated", bob.passwordHash())).isTrue();
        assertThat(users.count()).isEqualTo(5);
    }

    @Test
    void aMissingPasswordFailsClosed() {
        env.setProperty("USER_CAROL_PASSWORD", "");
        assertThatThrownBy(() -> new SeedDataLoader(users, encoder, env).load()).isInstanceOf(IllegalStateException.class).hasMessageContaining("USER_CAROL_PASSWORD");
    }

    @Test
    void theSeedFileContainsNoPasswordValue() throws Exception {
        String yaml = Files.readString(Path.of("src/main/resources/seed/users.yaml"));
        assertThat(yaml).doesNotContainIgnoringCase("{bcrypt}").doesNotContain("password:");
    }
}
