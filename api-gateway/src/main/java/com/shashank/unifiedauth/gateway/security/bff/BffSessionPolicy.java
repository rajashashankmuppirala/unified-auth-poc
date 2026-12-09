package com.shashank.unifiedauth.gateway.security.bff;

import jakarta.servlet.http.HttpSession;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * Session lifetime (T158, G-20): an idle limit (the servlet session timeout, 30 minutes) and an absolute limit (default 8 hours) after which the session ends whatever
 * the activity. A refresh that fails ends the session too (see {@link BffSessionService}). Pure and clock-driven so it can be tested without waiting.
 */
public final class BffSessionPolicy {

    private final Duration absolute;
    private final Clock clock;

    public BffSessionPolicy(Duration absolute, Clock clock) {
        this.absolute = absolute;
        this.clock = clock;
    }

    public boolean absoluteLimitReached(HttpSession session) {
        return absoluteLimitReached(Instant.ofEpochMilli(session.getCreationTime()));
    }

    public boolean absoluteLimitReached(Instant created) {
        return !clock.instant().isBefore(created.plus(absolute));
    }

    public Duration absolute() { return absolute; }
}
