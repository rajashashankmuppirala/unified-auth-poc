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

class FederatedIdentityRepositoryTest {

    EmbeddedDatabase db; UserRepository users; FederatedIdentityRepository links;

    @BeforeEach
    void setUp() {
        db = RepositoryTestSupport.newDatabase();
        var jdbc = RepositoryTestSupport.client(db);
        users = new UserRepository(jdbc, new org.springframework.jdbc.datasource.DataSourceTransactionManager(db)); links = new FederatedIdentityRepository(jdbc);
        users.insert(new UserAccount("usr_1", null, "One", "same@example.test", null, true, Instant.now()), Set.of("VIEWER"));
        users.insert(new UserAccount("usr_2", null, "Two", "same@example.test", null, true, Instant.now()), Set.of("VIEWER"));
    }

    @AfterEach
    void tearDown() { db.shutdown(); }

    @Test
    void linksAndFindsByIssuerAndSubjectOnly() {
        links.link("https://idp.example/realms/a", "sub-1", "usr_1");
        assertThat(links.findUserId("https://idp.example/realms/a", "sub-1")).contains("usr_1");
        assertThat(links.findUserId("https://idp.example/realms/a", "sub-2")).isEmpty();
        assertThat(links.findUserId("https://other.example", "sub-1")).as("same subject at another issuer is a different identity").isEmpty();
    }

    @Test
    void issuerAndSubjectPairIsUnique() {
        links.link("https://idp.example/realms/a", "sub-1", "usr_1");
        assertThatThrownBy(() -> links.link("https://idp.example/realms/a", "sub-1", "usr_2")).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void aLocalUserHasAtMostOneUpstreamIdentity() {
        links.link("https://idp.example/realms/a", "sub-1", "usr_1");
        assertThatThrownBy(() -> links.link("https://idp.example/realms/a", "sub-9", "usr_1")).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void anUnknownLocalUserCannotBeLinked() {
        assertThatThrownBy(() -> links.link("https://idp.example/realms/a", "sub-1", "usr_missing")).isInstanceOf(DataIntegrityViolationException.class);
    }
}
