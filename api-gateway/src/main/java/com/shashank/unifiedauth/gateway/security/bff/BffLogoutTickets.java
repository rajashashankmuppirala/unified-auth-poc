package com.shashank.unifiedauth.gateway.security.bff;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * One-time logout tickets (T161). RP-initiated central logout needs the ID token as a hint, and the browser must not be handed any token in a response body. So the BFF keeps
 * the hint server-side behind an opaque, single-use, 60-second ticket; the browser is sent to {@code /bff/logout/central?ticket=...}, which redirects to the Authorization
 * Server. The hint then appears only in that navigation's Location header, exactly as in SPA mode, and is an identity token that no API accepts.
 */
public class BffLogoutTickets {

    private record Ticket(String idTokenHint, Instant expires) { }

    private static final Duration TTL = Duration.ofSeconds(60);
    private final ConcurrentHashMap<String, Ticket> tickets = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();
    private final Clock clock;

    public BffLogoutTickets(Clock clock) { this.clock = clock; }

    public String issue(String idTokenHint) {
        purge();
        byte[] b = new byte[24];
        random.nextBytes(b);
        String id = Base64.getUrlEncoder().withoutPadding().encodeToString(b);
        tickets.put(id, new Ticket(idTokenHint, clock.instant().plus(TTL)));
        return id;
    }

    /** consumes the ticket: a second use, an unknown or an expired ticket yields nothing */
    public Optional<String> redeem(String id) {
        Ticket t = id == null ? null : tickets.remove(id);
        return t == null || !clock.instant().isBefore(t.expires()) ? Optional.empty() : Optional.of(t.idTokenHint());
    }

    private void purge() {
        Instant now = clock.instant();
        tickets.values().removeIf(t -> !now.isBefore(t.expires()));
    }
}
