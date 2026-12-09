package com.shashank.unifiedauth.projects;

import java.nio.charset.StandardCharsets;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.stereotype.Component;

/** Loads the sample fixtures once (T069, FR-068). A marker row records that it happened, so later edits survive a restart. */
@Component
public class SeedLoader implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(SeedLoader.class);
    private final DataSource dataSource;
    private final JdbcClient jdbc;

    public SeedLoader(DataSource dataSource, JdbcClient jdbc) { this.dataSource = dataSource; this.jdbc = jdbc; }

    @Override
    public void run(ApplicationArguments args) {
        if (jdbc.sql("SELECT COUNT(*) FROM seed_marker WHERE name = 'projects'").query(Integer.class).single() > 0) return;
        ResourceDatabasePopulator populator = new ResourceDatabasePopulator(new ClassPathResource("seed/projects.sql"));
        populator.setSqlScriptEncoding(StandardCharsets.UTF_8.name());
        populator.execute(dataSource);
        jdbc.sql("INSERT INTO seed_marker (name, loaded_at) VALUES ('projects', CURRENT_TIMESTAMP)").update();
        log.info("Loaded the sample project fixtures");
    }
}
