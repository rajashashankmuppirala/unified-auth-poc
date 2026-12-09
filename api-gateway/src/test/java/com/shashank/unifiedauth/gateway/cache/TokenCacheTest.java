package com.shashank.unifiedauth.gateway.cache;

import static com.shashank.unifiedauth.gateway.cache.CacheTestSupport.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.gateway.error.GatewayProblems;
import com.shashank.unifiedauth.gateway.exchange.TokenExchanger;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** T166, T167, T168: the token cache, with a movable clock and counting exchangers. No sleeping, no network, no randomness except the per-process fingerprint key. */
class TokenCacheTest {

    static final Duration MARGIN = Duration.ofSeconds(10);
    Time time;
    CountingExchanger exchanger;
    ScriptedSource source;
    SimpleMeterRegistry registry;
    CachingTokenExchanger cached;
    String binding = "-";

    @BeforeEach
    void setUp() {
        time = new Time();
        exchanger = new CountingExchanger(time);
        source = new ScriptedSource();
        registry = new SimpleMeterRegistry();
        cached = newCache(100);
    }

    CachingTokenExchanger newCache(int max) {
        return new CachingTokenExchanger(exchanger, source, new TokenCache(max, MARGIN, time, time), new CredentialFingerprint(), "api-gateway", () -> binding, events(), metrics(registry));
    }

    private double count(String result) {
        var c = registry.find("uagp.gateway.token.cache").tag("result", result).counter();
        return c == null ? 0 : c.count();
    }

    @Test
    void theSecondIdenticalRequestIsAHitAndNeedsNoExchange() {
        var a = pat("usr_1", "pat_AAAA", "project:read");
        var first = cached.exchange(a, route("service-a", "project:read"));
        var second = cached.exchange(a, route("service-a", "project:read"));
        assertThat(second.token()).isEqualTo(first.token());
        assertThat(exchanger.calls).hasValue(1);
        assertThat(count("miss")).isEqualTo(1);
        assertThat(count("hit")).isEqualTo(1);
    }

    @Test
    void theSourceIsConfirmedOnEveryRequestHitOrMiss() {
        var a = pat("usr_1", "pat_AAAA", "project:read");
        for (int i = 0; i < 5; i++) cached.exchange(a, route("service-a", "project:read"));
        assertThat(source.calls).as("revalidation is never skipped and never cached").hasValue(5);
        assertThat(exchanger.calls).hasValue(1);
    }

    @Test
    void anEntryLeavesTenSecondsBeforeTheTokenExpiresAndNeverLater() {
        var a = pat("usr_1", "pat_AAAA", "project:read");
        var r = route("service-a", "project:read");
        cached.exchange(a, r);                                              // token lives 120 s
        time.advance(Duration.ofSeconds(109));
        cached.exchange(a, r);
        assertThat(exchanger.calls).as("still cached at 109 s").hasValue(1);
        time.advance(Duration.ofSeconds(1));                                // 110 s: exactly the margin before expiry
        cached.exchange(a, r);
        assertThat(exchanger.calls).as("gone at 110 s, ten seconds before the token expires").hasValue(2);
    }

    @Test
    void readingAnEntryDoesNotExtendItsLife() {
        var a = pat("usr_1", "pat_AAAA", "project:read");
        var r = route("service-a", "project:read");
        cached.exchange(a, r);
        for (int i = 0; i < 10; i++) { time.advance(Duration.ofSeconds(10)); cached.exchange(a, r); }       // reads at 10, 20 ... 100 s
        assertThat(exchanger.calls).hasValue(1);
        time.advance(Duration.ofSeconds(10));                                                                // 110 s
        cached.exchange(a, r);
        assertThat(exchanger.calls).as("the many reads did not move the end").hasValue(2);
    }

    @Test
    void aTokenThatIsAlreadyWithinTheMarginOfExpiryIsNeverReused() {
        exchanger.beforeReturn = () -> { };
        var shortLived = new TokenExchanger() {
            int n;
            @Override public Result exchange(com.shashank.unifiedauth.gateway.principal.GatewayAuthentication a, com.shashank.unifiedauth.gateway.route.RouteProperties.Route r) {
                n++;
                return new Result(token(time.now.plusSeconds(5), "short" + n), r.audience());
            }
        };
        var c = new CachingTokenExchanger(shortLived, source, new TokenCache(10, MARGIN, time, time), new CredentialFingerprint(), "api-gateway", () -> "-", events(), metrics(registry));
        var a = pat("usr_1", "pat_AAAA", "project:read");
        c.exchange(a, route("service-a", "project:read"));
        c.exchange(a, route("service-a", "project:read"));
        assertThat(shortLived.n).as("5 s of life is less than the 10 s margin: stored already expired").isEqualTo(2);
    }

    @Test
    void aRevokedPatIsRefusedBeforeAnyCachedTokenIsConsidered() {
        var a = pat("usr_1", "pat_AAAA", "project:read");
        var r = route("service-a", "project:read");
        cached.exchange(a, r);
        source.failure = new GatewayProblems.UpstreamFailure(401, "The credential is not acceptable.");     // the Authorization Server now says: inactive
        assertThatThrownBy(() -> cached.exchange(a, r)).isInstanceOfSatisfying(GatewayProblems.UpstreamFailure.class, e -> assertThat(e.status()).isEqualTo(401));
        assertThat(exchanger.calls).as("and no exchange was attempted either").hasValue(1);
        source.failure = null;
        cached.exchange(a, r);
        assertThat(count("hit")).as("the refused request neither counted as a hit nor evicted anything it should not").isEqualTo(1);
    }

    @Test
    void whenTheSourceCannotBeConfirmedNothingIsServedEvenThoughAValidTokenIsCached() {
        var a = pat("usr_1", "pat_AAAA", "project:read");
        var r = route("service-a", "project:read");
        cached.exchange(a, r);
        source.failure = new GatewayProblems.UpstreamFailure(503, "The authorization service is unavailable.");
        assertThatThrownBy(() -> cached.exchange(a, r)).isInstanceOfSatisfying(GatewayProblems.UpstreamFailure.class, e -> assertThat(e.status()).isEqualTo(503));
        assertThat(exchanger.calls).hasValue(1);
        assertThat(count("hit")).as("fail closed: the still-valid cached token was NOT used").isZero();
    }

    @Test
    void differentPatsOfTheSameUserNeverShareAnEntry() {
        var r = route("service-a", "project:read");
        var one = cached.exchange(pat("usr_1", "pat_ONE", "project:read"), r);
        var two = cached.exchange(pat("usr_1", "pat_TWO", "project:read"), r);
        assertThat(two.token()).isNotEqualTo(one.token());
        assertThat(exchanger.calls).hasValue(2);
        cached.exchange(pat("usr_1", "pat_ONE", "project:read"), r);
        assertThat(exchanger.calls).as("each PAT has its own entry").hasValue(2);
    }

    @Test
    void differentUsersAudiencesAndScopesNeverShareAnEntry() {
        cached.exchange(pat("usr_1", "pat_AAAA", "project:read"), route("service-a", "project:read"));
        cached.exchange(pat("usr_2", "pat_AAAA", "project:read"), route("service-a", "project:read"));                  // same credential text, other subject
        cached.exchange(pat("usr_1", "pat_AAAA", "project:read"), route("service-b", "project:read"));                  // other audience
        cached.exchange(pat("usr_1", "pat_AAAA", "project:read"), route("service-a", "project:read", "project:write")); // other scopes
        assertThat(exchanger.calls).hasValue(4);
        cached.exchange(pat("usr_1", "pat_AAAA", "project:read"), route("service-a", "project:read"));
        assertThat(exchanger.calls).hasValue(4);
    }

    @Test
    void theScopeSetIsCanonicalSoOrderDoesNotMatter() {
        var a = pat("usr_1", "pat_AAAA", "project:read", "project:write");
        cached.exchange(a, route("service-a", "project:write", "project:read"));
        cached.exchange(a, route("service-a", "project:read", "project:write", "project:read"));
        assertThat(exchanger.calls).hasValue(1);
    }

    @Test
    void aChangeInTheSourcesCurrentPermissionsIsANewKey() {
        var a = jwt("usr_1", "access.token.value", "project:read", "project:write");
        var r = route("service-a", "project:read");
        source.scopes = Set.of("project:read", "project:write");           // what the Authorization Server says the source holds today
        cached.exchange(a, r);
        source.scopes = Set.of("project:read");                              // the Authorization Server: project:write was taken away
        cached.exchange(a, r);
        assertThat(exchanger.calls).as("permissions differ from when the entry was made: no hit").hasValue(2);
        source.roles = List.of("VIEWER");
        cached.exchange(a, r);
        assertThat(exchanger.calls).as("a role change too").hasValue(3);
    }

    @Test
    void differentCertificateBindingsNeverShareAnEntry() {
        var a = pat("usr_1", "pat_AAAA", "project:read");
        var r = route("service-a", "project:read");
        binding = "thumbprint-of-api-gateway";
        cached.exchange(a, r);
        binding = "thumbprint-of-api-gateway-2";
        cached.exchange(a, r);
        assertThat(exchanger.calls).hasValue(2);
        binding = "thumbprint-of-api-gateway";
        cached.exchange(a, r);
        assertThat(exchanger.calls).hasValue(2);
    }

    @Test
    void aFailedExchangeIsNotStoredAndTheNextRequestTriesAgain() {
        var a = pat("usr_1", "pat_AAAA", "project:read");
        var r = route("service-a", "project:read");
        exchanger.failure = new GatewayProblems.UpstreamFailure(503, "The authorization service is unavailable.");
        assertThatThrownBy(() -> cached.exchange(a, r)).isInstanceOf(GatewayProblems.UpstreamFailure.class);
        exchanger.failure = null;
        cached.exchange(a, r);
        assertThat(exchanger.calls).as("one failure, one success: nothing was remembered from the failure").hasValue(2);
        assertThat(count("miss")).isEqualTo(1);
    }

    @Test
    void theCacheIsBounded() {
        var small = newCache(3);
        for (int i = 0; i < 50; i++) small.exchange(pat("usr_" + i, "pat_" + i, "project:read"), route("service-a", "project:read"));
        var cache = new TokenCache(3, MARGIN, time, time);
        for (int i = 0; i < 50; i++) { int n = i; cache.getOrLoad(new TokenCacheKey("c" + n, "p", "a", "s", "h", "-", "g", "-"), () -> new TokenExchanger.Result(token(time.now.plusSeconds(120), "x" + n), "a")); }
        assertThat(cache.size()).isLessThanOrEqualTo(3);
    }

    @Test
    void concurrentIdenticalRequestsCauseOneExchangeAndDifferentKeysDoNotBlockEachOther() throws Exception {
        var a = pat("usr_1", "pat_AAAA", "project:read");
        var r = route("service-a", "project:read");
        CountDownLatch inExchange = new CountDownLatch(1), release = new CountDownLatch(1);
        exchanger.beforeReturn = () -> { inExchange.countDown(); try { release.await(5, java.util.concurrent.TimeUnit.SECONDS); } catch (InterruptedException e) { Thread.currentThread().interrupt(); } };
        ExecutorService pool = Executors.newFixedThreadPool(16);
        try {
            List<Future<TokenExchanger.Result>> same = new ArrayList<>();
            for (int i = 0; i < 12; i++) same.add(pool.submit(() -> cached.exchange(a, r)));
            assertThat(inExchange.await(5, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
            // while the first exchange is still in flight, a DIFFERENT key must be able to run its own exchange (it is not queued behind the first)
            var other = pat("usr_9", "pat_OTHER", "project:read");
            AtomicReference<Boolean> otherStarted = new AtomicReference<>(false);
            var counting = new TokenExchanger() {
                @Override public Result exchange(com.shashank.unifiedauth.gateway.principal.GatewayAuthentication x, com.shashank.unifiedauth.gateway.route.RouteProperties.Route y) { otherStarted.set(true); return new Result(token(time.now.plusSeconds(120), "other"), y.audience()); }
            };
            var independent = new CachingTokenExchanger(counting, source, new TokenCache(10, MARGIN, time, time), new CredentialFingerprint(), "api-gateway", () -> "-", events(), metrics(new SimpleMeterRegistry()));
            assertThat(pool.submit(() -> independent.exchange(other, r)).get(5, java.util.concurrent.TimeUnit.SECONDS)).isNotNull();
            release.countDown();
            Set<String> tokens = new java.util.HashSet<>();
            for (var f : same) tokens.add(f.get(5, java.util.concurrent.TimeUnit.SECONDS).token());
            assertThat(tokens).as("every caller got the one token").hasSize(1);
            assertThat(exchanger.calls).as("twelve parallel requests, one exchange").hasValue(1);
            assertThat(count("miss")).isEqualTo(1);
            assertThat(count("hit")).isEqualTo(11);
        } finally {
            release.countDown();
            pool.shutdownNow();
        }
    }

    @Test
    void theKeyNeverContainsTheCredentialAndFingerprintsDifferPerCredentialAndPerProcess() {
        var fp = new CredentialFingerprint();
        var a = pat("usr_1", "pat_0123456789abcdef_SECRETSECRETSECRETSECRETSECRETSECRET1", "project:read");
        var key = TokenCacheKey.of(fp, a, route("service-a", "project:read"), "perm", "api-gateway", "bind");
        assertThat(key.toString()).doesNotContain("SECRET").doesNotContain("pat_0123456789abcdef");
        assertThat(fp.of("one")).isNotEqualTo(fp.of("two")).hasSize(43);
        assertThat(new CredentialFingerprint().of("one")).as("another process, another key").isNotEqualTo(fp.of("one"));
        assertThat(key.tenant()).isEqualTo("-");
        assertThat(TokenCacheKey.canonical(List.of("b", "a", "b"))).isEqualTo("a b");
    }
}
