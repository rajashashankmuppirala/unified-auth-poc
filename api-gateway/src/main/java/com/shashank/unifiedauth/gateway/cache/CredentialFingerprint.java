package com.shashank.unifiedauth.gateway.cache;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * A non-reversible, per-process fingerprint of a source credential (FR-046): HMAC-SHA-256 under a random key that exists only in this process's memory. The raw credential never
 * becomes part of a cache key, two different credentials never share a fingerprint, and a fingerprint is useless outside this process.
 */
public final class CredentialFingerprint {

    private final byte[] key = new byte[32];

    public CredentialFingerprint() { new SecureRandom().nextBytes(key); }

    public CredentialFingerprint(byte[] fixedKeyForTests) { System.arraycopy(fixedKeyForTests, 0, key, 0, Math.min(key.length, fixedKeyForTests.length)); }

    public String of(String credential) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(credential.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("fingerprint unavailable", e);
        }
    }
}
