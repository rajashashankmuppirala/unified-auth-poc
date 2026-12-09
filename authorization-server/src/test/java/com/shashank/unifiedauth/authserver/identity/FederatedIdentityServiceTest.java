package com.shashank.unifiedauth.authserver.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.authserver.config.UagpProperties;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabase;

/** T040 / AC-067: account confusion is prevented by keying on (issuer, subject) only. */
class FederatedIdentityServiceTest {

    static final String KC = "https://idp.uagp.test:8444/realms/uagp";
    EmbeddedDatabase db; UserRepository users; FederatedIdentityService service;

    @BeforeEach
    void setUp() {
        db = RepositoryTestSupport.newDatabase();
        var jdbc = RepositoryTestSupport.client(db); var tm = new DataSourceTransactionManager(db);
        users = new UserRepository(jdbc, tm);
        UagpProperties props = new UagpProperties(null, Map.of(), null, null, null, UagpProperties.Federation.trusting(List.of(KC, "https://second.example/realms/x")), null);
        service = new FederatedIdentityService(users, new FederatedIdentityRepository(jdbc), props, tm);
    }

    @AfterEach
    void tearDown() { db.shutdown(); }

    @Test
    void twoUpstreamUsersWithTheSameEmailBecomeTwoLocalUsers() {
        UserAccount erin = service.resolve(KC, "sub-erin", "Erin", "shared.person@uagp.example");
        UserAccount frank = service.resolve(KC, "sub-frank", "Frank", "shared.person@uagp.example");
        assertThat(erin.id()).isNotEqualTo(frank.id());
        assertThat(users.count()).isEqualTo(2);
    }

    @Test
    void anUpstreamUserWithALocalUsersEmailDoesNotTakeOverTheLocalAccount() {
        users.insert(new UserAccount("usr_alice", "alice", "Alice", "alice@uagp.example", "{noop}x", true, Instant.now()), Set.of("USER", "ADMIN"));
        UserAccount upstream = service.resolve(KC, "sub-alice-upstream", "Alice Upstream", "alice@uagp.example");
        assertThat(upstream.id()).isNotEqualTo("usr_alice");
        assertThat(users.rolesOf(upstream.id())).containsExactly("VIEWER");
        assertThat(users.rolesOf("usr_alice")).containsExactlyInAnyOrder("USER", "ADMIN");
    }

    @Test
    void aReturningUserReusesTheSameLocalId() {
        UserAccount first = service.resolve(KC, "sub-erin", "Erin", "e@uagp.example");
        UserAccount second = service.resolve(KC, "sub-erin", "Erin Renamed", "changed@uagp.example");
        assertThat(second.id()).isEqualTo(first.id());
        assertThat(users.count()).isEqualTo(1);
    }

    @Test
    void theSameSubjectAtAnotherTrustedIssuerIsAnotherUser() {
        UserAccount a = service.resolve(KC, "same-sub", "A", null);
        UserAccount b = service.resolve("https://second.example/realms/x", "same-sub", "B", null);
        assertThat(a.id()).isNotEqualTo(b.id());
    }

    @Test
    void anUntrustedIssuerIsRefusedAndCreatesNothing() {
        assertThatThrownBy(() -> service.resolve("https://evil.example/realms/uagp", "sub-1", "X", null)).isInstanceOf(FederatedLoginException.class).hasMessageContaining("untrusted");
        assertThatThrownBy(() -> service.resolve(null, "sub-1", "X", null)).isInstanceOf(FederatedLoginException.class);
        assertThat(users.count()).isZero();
    }

    @Test
    void aBlankSubjectIsRefused() {
        assertThatThrownBy(() -> service.resolve(KC, " ", "X", null)).isInstanceOf(FederatedLoginException.class);
        assertThat(users.count()).isZero();
    }

    @Test
    void firstSignInCreatesAViewerWithNoPasswordAndNoLoginName() {
        UserAccount u = service.resolve(KC, "sub-new", "New Person", "new@uagp.example");
        assertThat(users.rolesOf(u.id())).containsExactly("VIEWER");
        assertThat(u.passwordHash()).isNull();
        assertThat(u.loginName()).isNull();
        assertThat(u.id()).startsWith("usr_");
    }

    @Test
    void aDisabledLocalRecordBlocksFederatedSignIn() {
        UserAccount u = service.resolve(KC, "sub-erin", "Erin", null);
        users.setEnabled(u.id(), false);
        assertThatThrownBy(() -> service.resolve(KC, "sub-erin", "Erin", null)).isInstanceOf(FederatedLoginException.class).hasMessageContaining("disabled");
    }

    @Test
    void aMissingDisplayNameFallsBackToTheSubject() {
        assertThat(service.resolve(KC, "sub-noname", null, null).displayName()).isEqualTo("sub-noname");
    }
}
