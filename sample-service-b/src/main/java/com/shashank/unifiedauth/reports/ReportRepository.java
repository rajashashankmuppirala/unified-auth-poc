package com.shashank.unifiedauth.reports;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** Report persistence (T066). Listings are filtered in SQL by owner or visibility, never trusted from the caller. */
@Repository
public class ReportRepository {

    private final JdbcClient jdbc;

    public ReportRepository(JdbcClient jdbc) { this.jdbc = jdbc; }

    private static Report map(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        Timestamp rebuilt = rs.getTimestamp("rebuilt_at");
        return new Report(rs.getString("id"), rs.getString("owner_id"), rs.getString("project_id"), rs.getString("title"), rs.getString("content"), rs.getString("visibility"),
                rs.getString("created_by_actor"), rs.getTimestamp("created_at").toInstant(), rebuilt == null ? null : rebuilt.toInstant());
    }

    public Optional<Report> findById(String id) { return jdbc.sql("SELECT * FROM report WHERE id = :id").param("id", id).query(ReportRepository::map).optional(); }

    public List<Report> listVisibleToUser(String ownerId) {
        return jdbc.sql("SELECT * FROM report WHERE owner_id = :o OR visibility = 'PUBLISHED' ORDER BY id").param("o", ownerId).query(ReportRepository::map).list();
    }

    public List<Report> listPublished() { return jdbc.sql("SELECT * FROM report WHERE visibility = 'PUBLISHED' ORDER BY id").query(ReportRepository::map).list(); }

    public Report insert(String ownerId, String projectId, String title, String content, String actor) {
        String id = "rpt-" + UUID.randomUUID().toString().substring(0, 12);
        jdbc.sql("INSERT INTO report (id, owner_id, project_id, title, content, visibility, created_by_actor, created_at) VALUES (:id, :o, :p, :t, :c, 'PRIVATE', :a, :now)")
                .param("id", id).param("o", ownerId).param("p", projectId).param("t", title).param("c", content).param("a", actor).param("now", Timestamp.from(Instant.now())).update();
        return findById(id).orElseThrow();
    }

    /** marks every report as rebuilt now; returns how many (the background operation, T141) */
    public int markAllRebuilt() { return jdbc.sql("UPDATE report SET rebuilt_at = :now").param("now", java.sql.Timestamp.from(java.time.Instant.now())).update(); }

    public boolean delete(String id) { return jdbc.sql("DELETE FROM report WHERE id = :id").param("id", id).update() == 1; }
}
