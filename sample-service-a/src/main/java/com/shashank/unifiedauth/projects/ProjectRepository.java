package com.shashank.unifiedauth.projects;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** Project persistence (T065). Reads can be filtered by owner; updates use optimistic locking and report whether the row changed. */
@Repository
public class ProjectRepository {

    private final JdbcClient jdbc;

    public ProjectRepository(JdbcClient jdbc) { this.jdbc = jdbc; }

    private static Project map(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        return new Project(rs.getString("id"), rs.getString("owner_id"), rs.getString("name"), rs.getString("description"), rs.getString("visibility"), rs.getString("status"),
                rs.getLong("version"), rs.getTimestamp("created_at").toInstant(), rs.getTimestamp("updated_at").toInstant());
    }

    public Optional<Project> findById(String id) {
        return jdbc.sql("SELECT * FROM project WHERE id = :id").param("id", id).query(ProjectRepository::map).optional();
    }

    /** the caller's own projects and every published one */
    public List<Project> listVisibleToUser(String ownerId) {
        return jdbc.sql("SELECT * FROM project WHERE owner_id = :o OR visibility = 'PUBLISHED' ORDER BY id").param("o", ownerId).query(ProjectRepository::map).list();
    }

    public List<Project> listPublished() {
        return jdbc.sql("SELECT * FROM project WHERE visibility = 'PUBLISHED' ORDER BY id").query(ProjectRepository::map).list();
    }

    public Project insert(String ownerId, String name, String description, String visibility) {
        String id = "prj-" + UUID.randomUUID().toString().substring(0, 12);
        Timestamp now = Timestamp.from(Instant.now());
        jdbc.sql("INSERT INTO project (id, owner_id, name, description, visibility, status, version, created_at, updated_at) VALUES (:id, :o, :n, :d, :v, 'ACTIVE', 0, :t, :t)")
                .param("id", id).param("o", ownerId).param("n", name).param("d", description).param("v", visibility).param("t", now).update();
        return findById(id).orElseThrow();
    }

    /** @return true if the row existed at {@code expectedVersion} and was updated */
    public boolean update(String id, long expectedVersion, String name, String description, String visibility) {
        return jdbc.sql("UPDATE project SET name = :n, description = :d, visibility = :v, version = version + 1, updated_at = :t WHERE id = :id AND version = :ver AND status = 'ACTIVE'")
                .param("n", name).param("d", description).param("v", visibility).param("t", Timestamp.from(Instant.now())).param("id", id).param("ver", expectedVersion).update() == 1;
    }

    /** archive is one-way; true if this call changed it */
    public boolean archive(String id) {
        return jdbc.sql("UPDATE project SET status = 'ARCHIVED', version = version + 1, updated_at = :t WHERE id = :id AND status = 'ACTIVE'")
                .param("t", Timestamp.from(Instant.now())).param("id", id).update() == 1;
    }
}
