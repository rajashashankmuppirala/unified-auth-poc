package com.shashank.unifiedauth.authserver.pat;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * HMAC-SHA-256 over the full token with a versioned key held outside the database and source control (T098). A fast keyed hash is right for 256-bit random
 * secrets. Comparison is constant time. An unknown lookup id still computes one HMAC, so timing does not reveal whether a PAT exists.
 */
@Component
public class PatHasher {

    @ConfigurationProperties("uagp.pat")
    public record Properties(String hashKey, java.time.Duration defaultTtl, java.time.Duration maxTtl) {
        public Properties {
            defaultTtl = defaultTtl == null ? java.time.Duration.ofDays(30) : defaultTtl;
            maxTtl = maxTtl == null ? java.time.Duration.ofDays(90) : maxTtl;
            if (maxTtl.compareTo(java.time.Duration.ofDays(90)) > 0 || defaultTtl.compareTo(maxTtl) > 0) throw new IllegalArgumentException("PAT lifetimes must satisfy default <= max <= 90 days");
        }
    }

    public static final int CURRENT_VERSION = 1;
    private final Map<Integer, byte[]> keys;

    public PatHasher(Properties props) {
        if (props.hashKey() == null || props.hashKey().length() < 32) throw new IllegalStateException("uagp.pat.hash-key (PAT_HASH_KEY) must be set to at least 32 characters. Run scripts/setup.sh.");
        this.keys = Map.of(CURRENT_VERSION, props.hashKey().getBytes(StandardCharsets.UTF_8));
    }

    public byte[] hash(int version, String token) {
        byte[] key = keys.get(version);
        if (key == null) throw new IllegalStateException("Unknown PAT hash version");
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(token.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("HMAC unavailable", e);
        }
    }

    public boolean matches(byte[] stored, int version, String token) {
        return MessageDigest.isEqual(stored, hash(version, token));
    }
}
