package com.shashank.unifiedauth.authserver.pat;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** PAT format {@code pat_<16 hex lookup>_<43 base64url secret>}: 32 random bytes from SecureRandom for the secret, 8 for the lookup id (T098). */
public final class PatCodec {

    public static final Pattern FORMAT = Pattern.compile("^pat_([0-9a-f]{16})_([A-Za-z0-9_-]{43})$");
    private static final SecureRandom RANDOM = new SecureRandom();

    private PatCodec() { }

    public record Generated(String token, String lookupId) { }

    public static Generated generate() {
        byte[] lookup = new byte[8], secret = new byte[32];
        RANDOM.nextBytes(lookup);
        RANDOM.nextBytes(secret);
        String lookupId = HexFormat.of().formatHex(lookup);
        return new Generated("pat_" + lookupId + "_" + Base64.getUrlEncoder().withoutPadding().encodeToString(secret), lookupId);
    }

    /** the lookup id of a well-formed token, empty for anything else; parsing is by fixed lengths and never throws */
    public static Optional<String> lookupId(String token) {
        if (token == null) return Optional.empty();
        Matcher m = FORMAT.matcher(token);
        return m.matches() ? Optional.of(m.group(1)) : Optional.empty();
    }
}
