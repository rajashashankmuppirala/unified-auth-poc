package com.shashank.unifiedauth.authserver.pat;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** PAT persistence (T099): conditional single-statement revoke, throttled last-used update, owner-filtered queries. The hash is read only by {@link #findByLookupId}. */
@Repository
public class PatRepository {

    public static final Duration LAST_USED_WINDOW = Duration.ofSeconds(60);

    public record Stored(PersonalAccessToken token, byte[] secretHash, int hashVersion) { }

    private final JdbcClient jdbc;

    public PatRepository(JdbcClient jdbc) { this.jdbc = jdbc; }

    private static PersonalAccessToken map(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        return new PersonalAccessToken(rs.getString("id"), rs.getString("user_id"), rs.getString("name"), rs.getString("lookup_id").trim(), Arrays.asList(rs.getString("scopes").split(" ")),
                rs.getString("tenant"), rs.getTimestamp("created_at").toInstant(), rs.getTimestamp("expires_at").toInstant(), instant(rs.getTimestamp("last_used_at")),
                instant(rs.getTimestamp("revoked_at")), rs.getString("revoked_by"));
    }

    private static Instant instant(Timestamp t) { return t == null ? null : t.toInstant(); }

    public void insert(PersonalAccessToken t, byte[] hash, int version) {
        jdbc.sql("INSERT INTO personal_access_token (id, user_id, name, lookup_id, secret_hash, hash_version, scopes, tenant, created_at, expires_at) VALUES (:id, :u, :n, :l, :h, :v, :s, :t, :c, :e)")
                .param("id", t.id()).param("u", t.userId()).param("n", t.name()).param("l", t.lookupId()).param("h", hash).param("v", version).param("s", String.join(" ", t.scopes()))
                .param("t", t.tenant()).param("c", Timestamp.from(t.createdAt())).param("e", Timestamp.from(t.expiresAt())).update();
    }

    public Optional<Stored> findByLookupId(String lookupId) {
        return jdbc.sql("SELECT * FROM personal_access_token WHERE lookup_id = :l").param("l", lookupId)
                .query((rs, n) -> new Stored(map(rs, n), rs.getBytes("secret_hash"), rs.getInt("hash_version"))).optional();
    }

    public Optional<PersonalAccessToken> findById(String id) { return jdbc.sql("SELECT * FROM personal_access_token WHERE id = :id").param("id", id).query(PatRepository::map).optional(); }

    public List<PersonalAccessToken> listByUser(String userId) { return jdbc.sql("SELECT * FROM personal_access_token WHERE user_id = :u ORDER BY created_at, id").param("u", userId).query(PatRepository::map).list(); }

    public List<PersonalAccessToken> listAll() { return jdbc.sql("SELECT * FROM personal_access_token ORDER BY created_at, id").query(PatRepository::map).list(); }

    public boolean unrevokedNameExists(String userId, String name) {
        return jdbc.sql("SELECT COUNT(*) FROM personal_access_token WHERE user_id = :u AND name = :n AND revoked_at IS NULL").param("u", userId).param("n", name).query(Integer.class).single() > 0;
    }

    /** One conditional statement: idempotent, and the first revocation time is kept. @return true if this call revoked it */
    public boolean revoke(String id, String by, Instant now) {
        return jdbc.sql("UPDATE personal_access_token SET revoked_at = :t, revoked_by = :b WHERE id = :id AND revoked_at IS NULL").param("t", Timestamp.from(now)).param("b", by).param("id", id).update() == 1;
    }

    /** at most once per window */
    public boolean touchLastUsed(String id, Instant now) {
        return jdbc.sql("UPDATE personal_access_token SET last_used_at = :now WHERE id = :id AND (last_used_at IS NULL OR last_used_at < :cutoff)")
                .param("now", Timestamp.from(now)).param("id", id).param("cutoff", Timestamp.from(now.minus(LAST_USED_WINDOW))).update() == 1;
    }
}
