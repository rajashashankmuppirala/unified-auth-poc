package com.shashank.unifiedauth.authserver.identity;

import javax.sql.DataSource;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabase;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseBuilder;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseType;

/** A fresh H2 database with the real schema.sql, no Spring context. */
public final class RepositoryTestSupport {
    private RepositoryTestSupport() { }

    public static EmbeddedDatabase newDatabase() {
        return new EmbeddedDatabaseBuilder().setType(EmbeddedDatabaseType.H2).generateUniqueName(true).addScript("schema.sql").build();
    }

    public static JdbcClient client(DataSource ds) {
        return JdbcClient.create(ds);
    }
}
