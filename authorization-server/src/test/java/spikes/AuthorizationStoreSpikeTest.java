package spikes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.Principal;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabase;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseBuilder;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

/**
 * SPIKE 4a (throwaway, T026): JdbcOAuth2AuthorizationService round trip with our principal type (a plain
 * UsernamePasswordAuthenticationToken whose name is the local user ID) and our custom claims, on H2.
 */
class AuthorizationStoreSpikeTest {

    static EmbeddedDatabase db; static JdbcTemplate jdbc; static JdbcRegisteredClientRepository clients; static JdbcOAuth2AuthorizationService service;
    static RegisteredClient rc;

    @BeforeAll
    static void setUp() {
        db = new EmbeddedDatabaseBuilder().setType(EmbeddedDatabaseType.H2).setName("spike4a")
                .addScript("org/springframework/security/oauth2/server/authorization/client/oauth2-registered-client-schema.sql")
                .addScript("org/springframework/security/oauth2/server/authorization/oauth2-authorization-schema.sql").build();
        jdbc = new JdbcTemplate(db);
        clients = new JdbcRegisteredClientRepository(jdbc);
        rc = RegisteredClient.withId("c1").clientId("spa-app-a").clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).redirectUri("https://app-a.uagp.test:8443/callback").scope("project:read").build();
        clients.save(rc);
        service = new JdbcOAuth2AuthorizationService(jdbc, clients);
    }

    @AfterAll
    static void tearDown() { db.shutdown(); }

    @Test
    void ourPrincipalAndClaimsSurviveASaveAndLoad() {
        Instant iat = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        OAuth2AccessToken at = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "access-token-value-1", iat, iat.plus(Duration.ofSeconds(300)), Set.of("project:read"));
        Map<String, Object> inner = new java.util.LinkedHashMap<>(); inner.put("sub", "other");
        Map<String, Object> act = new java.util.LinkedHashMap<>(); act.put("sub", "api-gateway"); act.put("act", java.util.Collections.unmodifiableMap(inner));
        Map<String, Object> claims = new java.util.LinkedHashMap<>();
        claims.put("sub", "usr_00000000-0000-0000-0000-000000000001"); claims.put("token_use", "external"); claims.put("principal_type", "user");
        claims.put("roles", new java.util.ArrayList<>(List.of("USER"))); claims.put("act", java.util.Collections.unmodifiableMap(act));
        UsernamePasswordAuthenticationToken principal = new UsernamePasswordAuthenticationToken("usr_00000000-0000-0000-0000-000000000001", null,
                List.<GrantedAuthority>of(new SimpleGrantedAuthority("ROLE_USER")));
        OAuth2Authorization auth = OAuth2Authorization.withRegisteredClient(rc).id("a1").principalName(principal.getName())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).authorizedScopes(Set.of("project:read"))
                .attribute(Principal.class.getName(), principal)
                .token(at, m -> m.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, claims)).build();
        service.save(auth);

        OAuth2Authorization byId = service.findById("a1");
        OAuth2Authorization byToken = service.findByToken("access-token-value-1", OAuth2TokenType.ACCESS_TOKEN);
        assertThat(byId).isNotNull(); assertThat(byToken).isNotNull();
        assertThat(byToken.getId()).isEqualTo("a1");
        assertThat(byToken.getPrincipalName()).isEqualTo("usr_00000000-0000-0000-0000-000000000001");
        Object p = byToken.getAttribute(Principal.class.getName());
        assertThat(p).isInstanceOf(UsernamePasswordAuthenticationToken.class);
        assertThat(((UsernamePasswordAuthenticationToken) p).getName()).isEqualTo("usr_00000000-0000-0000-0000-000000000001");
        assertThat(((UsernamePasswordAuthenticationToken) p).getAuthorities()).extracting(GrantedAuthority::getAuthority).containsExactly("ROLE_USER");
        Map<String, Object> loaded = byToken.getAccessToken().getClaims();
        assertThat(loaded).containsEntry("token_use", "external").containsEntry("principal_type", "user").containsEntry("roles", List.of("USER"));
        assertThat(loaded.get("act")).isEqualTo(Map.of("sub", "api-gateway", "act", Map.of("sub", "other")));   // equality by content
        assertThat(byToken.getAccessToken().isActive()).isTrue();
        assertThat(byToken.getAccessToken().getToken().getExpiresAt()).isEqualTo(iat.plus(Duration.ofSeconds(300)));
        System.out.println("SPIKE4A round trip OK: principal=" + p.getClass().getSimpleName() + " claims keys=" + new java.util.TreeSet<>(loaded.keySet()));
    }

    @Test
    void invalidatedTokensAreStoredAsInactiveAndRemoveDeletesTheRow() {
        Instant iat = Instant.now();
        OAuth2AccessToken at = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "access-token-value-2", iat, iat.plusSeconds(300), Set.of("project:read"));
        OAuth2Authorization a = OAuth2Authorization.withRegisteredClient(rc).id("a2").principalName("usr_x").authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .attribute(Principal.class.getName(), new UsernamePasswordAuthenticationToken("usr_x", null, List.of())).token(at).build();
        service.save(a);
        service.save(OAuth2Authorization.from(a).invalidate(at).build());   // what revocation does
        assertThat(service.findByToken("access-token-value-2", OAuth2TokenType.ACCESS_TOKEN).getAccessToken().isActive()).isFalse();
        service.remove(a);
        assertThat(service.findById("a2")).isNull();
        System.out.println("SPIKE4A invalidation round trip OK (token inactive after invalidate; row removed)");
    }

    /** Pitfall: JDK immutable collections are not on the Jackson 3 allow-list. */
    @Test
    void jdkImmutableCollectionsInClaimsDoNotRoundTrip() {
        Instant iat = Instant.now();
        OAuth2AccessToken at = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "access-token-value-4", iat, iat.plusSeconds(300), Set.of("project:read"));
        OAuth2Authorization a = OAuth2Authorization.withRegisteredClient(rc).id("a4").principalName("usr_z").authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .attribute(Principal.class.getName(), new UsernamePasswordAuthenticationToken("usr_z", null, List.of()))
                .token(at, m -> m.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, Map.of("act", Map.of("sub", "x")))).build();
        service.save(a);
        assertThatThrownBy(() -> service.findById("a4")).hasRootCauseInstanceOf(tools.jackson.databind.exc.InvalidTypeIdException.class);
        System.out.println("SPIKE4A pitfall confirmed: Map.of/List.of in stored claims fail to deserialize (InvalidTypeIdException); use LinkedHashMap/ArrayList/Collections.unmodifiable*");
        service.remove(a);
    }

    /** What happens to a principal subclass: record the observed behaviour. */
    static class CustomPrincipal extends UsernamePasswordAuthenticationToken {
        CustomPrincipal(String n) { super(n, null, List.of()); }
    }

    @Test
    void aPrincipalSubclassIsStoredAsThePlainTypeOrRejectedNeverSilentlyKept() {
        Instant iat = Instant.now();
        OAuth2AccessToken at = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "access-token-value-3", iat, iat.plusSeconds(300), Set.of("project:read"));
        OAuth2Authorization a = OAuth2Authorization.withRegisteredClient(rc).id("a3").principalName("usr_y").authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .attribute(Principal.class.getName(), new CustomPrincipal("usr_y")).token(at).build();
        String observed;
        try {
            service.save(a);
            Object p = service.findById("a3").getAttribute(Principal.class.getName());
            observed = "loaded as " + p.getClass().getName();
            assertThat(p).isNotInstanceOf(CustomPrincipal.class);   // the subclass identity is not preserved
        } catch (RuntimeException e) { observed = "rejected: " + e.getClass().getSimpleName(); }
        System.out.println("SPIKE4A principal subclass " + observed);
    }
}
