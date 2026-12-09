package com.shashank.unifiedauth.gateway.cache;

import com.github.benmanes.caffeine.cache.Ticker;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.shashank.unifiedauth.gateway.audit.GatewayEvents;
import com.shashank.unifiedauth.gateway.exchange.TokenExchanger;
import com.shashank.unifiedauth.gateway.metrics.ExchangeMetrics;
import com.shashank.unifiedauth.gateway.principal.GatewayAuthentication;
import com.shashank.unifiedauth.gateway.principal.GatewayPrincipal;
import com.shashank.unifiedauth.gateway.route.RouteProperties;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/** Deterministic fixtures for the cache tests: one movable time source for the clock and the cache's ticker, counting exchangers, and scripted source revalidation. */
final class CacheTestSupport {
    private CacheTestSupport() { }

    /** one notion of "now" for both the token expiry arithmetic and Caffeine's expiry */
    static final class Time extends Clock implements Ticker {
        final Instant start = Instant.parse("2026-12-09T10:00:00Z");
        volatile Instant now = start;
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
        @Override public long read() { return Duration.between(start, now).toNanos(); }
        void advance(Duration d) { now = now.plus(d); }
    }

    /** an internal-token look-alike whose only meaningful content is its expiry (the cache reads nothing else) */
    static String token(Instant expires, String tag) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), new JWTClaimsSet.Builder().subject(tag).expirationTime(Date.from(expires)).jwtID(tag).build());
            jwt.sign(new MACSigner(new byte[32]));
            return jwt.serialize();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    static RouteProperties.Route route(String audience, String... scopes) {
        return new RouteProperties.Route("r-" + audience, "/api/x", List.of("GET"), "service-a", audience, List.of(scopes), List.of(), List.of("user"), List.of("jwt", "pat"));
    }

    static GatewayAuthentication pat(String user, String patValue, String... scopes) { return auth(user, GatewayPrincipal.Mechanism.PAT, patValue, scopes); }

    static GatewayAuthentication jwt(String user, String jwtValue, String... scopes) { return auth(user, GatewayPrincipal.Mechanism.JWT, jwtValue, scopes); }

    private static GatewayAuthentication auth(String user, GatewayPrincipal.Mechanism m, String credential, String... scopes) {
        var p = new GatewayPrincipal(user, GatewayPrincipal.Type.USER, "spa-app-a", m, "ref", Set.of(scopes), List.of("USER"), "interactive", null);
        return new GatewayAuthentication(p, credential, java.util.Arrays.stream(scopes).map(s -> new SimpleGrantedAuthority("SCOPE_" + s)).toList());
    }

    /** a real exchange stand-in that counts calls and can be told to fail or to pause */
    static final class CountingExchanger implements TokenExchanger {
        final AtomicInteger calls = new AtomicInteger();
        final Time time;
        volatile RuntimeException failure;
        volatile Runnable beforeReturn = () -> { };
        CountingExchanger(Time time) { this.time = time; }
        @Override public Result exchange(GatewayAuthentication a, RouteProperties.Route route) {
            int n = calls.incrementAndGet();
            beforeReturn.run();
            if (failure != null) throw failure;
            return new Result(token(time.now.plusSeconds(120), "t" + n + "-" + a.gatewayPrincipal().id() + "-" + route.audience()), route.audience());
        }
    }

    /** source revalidation that answers what the test says the Authorization Server says */
    static final class ScriptedSource implements SourceRevalidator {
        final AtomicInteger calls = new AtomicInteger();
        volatile RuntimeException failure;
        volatile Set<String> scopes = Set.of("project:read");
        volatile List<String> roles = List.of("USER");
        @Override public Current revalidate(GatewayAuthentication authentication) {
            calls.incrementAndGet();
            if (failure != null) throw failure;
            return new Current(scopes, roles);
        }
    }

    static GatewayEvents events() { return new GatewayEvents(new StaticListableBeanFactory().getBeanProvider(ExchangeMetrics.class)); }

    static ExchangeMetrics metrics(SimpleMeterRegistry registry) { return new ExchangeMetrics(registry); }
}
