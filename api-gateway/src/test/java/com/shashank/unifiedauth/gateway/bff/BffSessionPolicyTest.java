package com.shashank.unifiedauth.gateway.bff;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.gateway.security.bff.BffLogoutTickets;
import com.shashank.unifiedauth.gateway.security.bff.BffSessionPolicy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;

/** T158, T161: the absolute limit and the one-time logout ticket, with a movable clock (no waiting). */
class BffSessionPolicyTest {

    static final class MovableClock extends Clock {
        Instant now = Instant.parse("2026-12-09T10:00:00Z");
        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId z) { return this; }
        @Override public Instant instant() { return now; }
    }

    @Test
    void theAbsoluteLimitEndsASessionWhateverItsActivity() {
        var clock = new MovableClock();
        var policy = new BffSessionPolicy(Duration.ofHours(8), clock);
        Instant created = clock.now;
        assertThat(policy.absoluteLimitReached(created)).isFalse();
        clock.now = created.plus(Duration.ofHours(8)).minusSeconds(1);
        assertThat(policy.absoluteLimitReached(created)).isFalse();
        clock.now = created.plus(Duration.ofHours(8));
        assertThat(policy.absoluteLimitReached(created)).as("exactly at the limit").isTrue();
    }

    @Test
    void aLogoutTicketWorksOnceAndOnlyBriefly() {
        var clock = new MovableClock();
        var tickets = new BffLogoutTickets(clock);
        String a = tickets.issue("hint-a"), b = tickets.issue("hint-b");
        assertThat(a).isNotEqualTo(b).hasSizeGreaterThan(20);
        assertThat(tickets.redeem(a)).contains("hint-a");
        assertThat(tickets.redeem(a)).as("single use").isEmpty();
        clock.now = clock.now.plusSeconds(61);
        assertThat(tickets.redeem(b)).as("expired after 60 seconds").isEmpty();
        assertThat(tickets.redeem("never-issued")).isEmpty();
        assertThat(tickets.redeem(null)).isEmpty();
    }
}
