package com.shashank.unifiedauth.authserver.identity;

import java.io.InputStream;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.core.io.ClassPathResource;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.yaml.snakeyaml.Yaml;

/**
 * Idempotent seed loader (T029). Inserts missing users with fixed identifiers. The password comes from the named
 * property, never from the repository. An existing user is left untouched unless the configured password no
 * longer matches, in which case only the hash is replaced. Two starts therefore produce identical rows.
 */
@Component
public class SeedDataLoader implements org.springframework.beans.factory.SmartInitializingSingleton {

    private static final Logger log = LoggerFactory.getLogger(SeedDataLoader.class);

    private final UserRepository users;
    private final PasswordEncoder encoder;
    private final Environment env;

    public SeedDataLoader(UserRepository users, PasswordEncoder encoder, Environment env) {
        this.users = users;
        this.encoder = encoder;
        this.env = env;
    }

    /**
     * Runs while the context is still being built, BEFORE the web server starts listening, so the server never accepts a request while its users or
     * client registrations are missing (found by the outage test: a restart answered early and failed closed until seeding finished).
     */
    @Override
    public void afterSingletonsInstantiated() {
        try { run(null); }
        catch (RuntimeException e) { throw e; }                  // fail closed: a missing seed password stops startup
        catch (Exception e) { throw new IllegalStateException("Seeding the users failed", e); }
    }

    public void run(ApplicationArguments args) throws Exception {
        load();
    }

    @SuppressWarnings("unchecked")
    public void load() throws Exception {
        try (InputStream in = new ClassPathResource("seed/users.yaml").getInputStream()) {
            Map<String, Object> doc = new Yaml().load(in);
            for (Map<String, Object> u : (List<Map<String, Object>>) doc.get("users")) {
                seed(u);
            }
        }
    }

    @SuppressWarnings("unchecked")
    private void seed(Map<String, Object> u) {
        String id = (String) u.get("id");
        String property = (String) u.get("passwordProperty");
        String raw = env.getProperty(property);
        if (raw == null || raw.isBlank()) {
            // Fail closed: a seeded account without a configured password must not exist.
            throw new IllegalStateException("Seed password '" + property + "' is not set. Run scripts/setup.sh to generate .env.");
        }
        var existing = users.findById(id);
        if (existing.isEmpty()) {
            Set<String> roles = new LinkedHashSet<>((List<String>) u.get("roles"));
            users.insert(new UserAccount(id, (String) u.get("loginName"), (String) u.get("displayName"), (String) u.get("email"),
                    encoder.encode(raw), (Boolean) u.get("enabled"), Instant.now()), roles);
            log.info("Seeded user {}", id);
        } else if (!encoder.matches(raw, existing.get().passwordHash())) {
            users.updatePasswordHash(id, encoder.encode(raw));
            log.info("Updated password hash of seeded user {} (configured password changed)", id);
        }
    }
}
