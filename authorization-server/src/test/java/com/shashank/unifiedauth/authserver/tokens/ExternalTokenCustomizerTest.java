package com.shashank.unifiedauth.authserver.tokens;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.authserver.identity.UserAccount;
import com.shashank.unifiedauth.authserver.identity.UserRepository;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabase;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseBuilder;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;

/** T036: profile A (human) and profile B (machine), per docs/architecture/token-claims.md. */
class ExternalTokenCustomizerTest {

    EmbeddedDatabase db; UserRepository users; ExternalTokenCustomizer customizer;
    static final RegisteredClient APP_A = RegisteredClient.withId("spa-app-a").clientId("spa-app-a").clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).redirectUri("https://app-a.uagp.localhost:9444/callback")
            .scopes(s -> s.addAll(List.of("openid", "project:read", "project:write", "report:read"))).build();
    static final RegisteredClient AUTOMATION = RegisteredClient.withId("external-automation-client").clientId("external-automation-client")
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC).clientSecret("{noop}x")
            .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).scope("report:read").build();

    @BeforeEach
    void setUp() {
        db = new EmbeddedDatabaseBuilder().setType(EmbeddedDatabaseType.H2).generateUniqueName(true).addScript("schema.sql").build();
        users = new UserRepository(org.springframework.jdbc.core.simple.JdbcClient.create(db), new DataSourceTransactionManager(db));
        users.insert(new UserAccount("usr_viewer", "victor", "Victor", null, "{noop}x", true, Instant.now()), Set.of("VIEWER"));
        users.insert(new UserAccount("usr_user", "alice", "Alice", null, "{noop}x", true, Instant.now()), Set.of("USER"));
        users.insert(new UserAccount("usr_off", "dana", "Dana", null, "{noop}x", false, Instant.now()), Set.of("USER"));
        customizer = new ExternalTokenCustomizer(users);
    }

    @AfterEach
    void tearDown() { db.shutdown(); }

    private JwtEncodingContext context(RegisteredClient client, AuthorizationGrantType grant, String principal, Set<String> scopes) {
        Authentication p = new UsernamePasswordAuthenticationToken(principal, null, List.of());
        JwtClaimsSet.Builder claims = JwtClaimsSet.builder().issuer("https://auth.uagp.localhost:9444").subject(principal);
        return JwtEncodingContext.with(JwsHeader.with(SignatureAlgorithm.RS256), claims).registeredClient(client).principal(p)
                .authorizedScopes(scopes).tokenType(OAuth2TokenType.ACCESS_TOKEN).authorizationGrantType(grant).build();
    }

    @Test
    void humanTokenFollowsProfileA() {
        JwtEncodingContext ctx = context(APP_A, AuthorizationGrantType.AUTHORIZATION_CODE, "usr_user", Set.of("openid", "project:read", "project:write", "report:read"));
        customizer.customize(ctx);
        JwtClaimsSet c = ctx.getClaims().build();
        assertThat(ctx.getJwsHeader().build().getType()).isEqualTo("at+jwt");
        assertThat(c.getAudience()).containsExactly("gateway-api");
        assertThat((String) c.getClaim("client_id")).isEqualTo("spa-app-a");
        assertThat((String) c.getClaim("token_use")).isEqualTo("external");
        assertThat((String) c.getClaim("principal_type")).isEqualTo("user");
        assertThat((String) c.getClaim("auth_method")).isEqualTo("interactive");
        assertThat(c.getSubject()).isEqualTo("usr_user");
        assertThat((List<String>) c.getClaim("roles")).containsExactly("USER");
    }

    @Test
    void aViewersTokenNeverContainsWriteScopesEvenIfTheyWereAuthorized() {
        JwtEncodingContext ctx = context(APP_A, AuthorizationGrantType.AUTHORIZATION_CODE, "usr_viewer", Set.of("openid", "project:read", "project:write"));
        customizer.customize(ctx);
        assertThat((Set<String>) ctx.getClaims().build().getClaim("scope")).containsExactlyInAnyOrder("openid", "project:read");
    }

    @Test
    void machineTokenFollowsProfileB() {
        JwtEncodingContext ctx = context(AUTOMATION, AuthorizationGrantType.CLIENT_CREDENTIALS, "external-automation-client", Set.of("report:read"));
        customizer.customize(ctx);
        JwtClaimsSet c = ctx.getClaims().build();
        assertThat(c.getSubject()).as("machine subject is the client id").isEqualTo("external-automation-client");
        assertThat((String) c.getClaim("principal_type")).isEqualTo("machine");
        assertThat((String) c.getClaim("auth_method")).isEqualTo("client_credentials");
        assertThat(c.getAudience()).containsExactly("gateway-api");
        assertThat((String) c.getClaim("token_use")).isEqualTo("external");
        assertThat(c.<Object>getClaim("roles")).as("machines have no roles").isNull();
        assertThat(ctx.getJwsHeader().build().getType()).isEqualTo("at+jwt");
    }

    @Test
    void aDisabledUserCannotObtainATokenEvenWithAValidCode() {
        JwtEncodingContext ctx = context(APP_A, AuthorizationGrantType.AUTHORIZATION_CODE, "usr_off", Set.of("openid"));
        assertThatThrownBy(() -> customizer.customize(ctx)).isInstanceOf(OAuth2AuthenticationException.class).hasMessageContaining("disabled");
    }

    @Test
    void anUnknownSubjectIsRefused() {
        JwtEncodingContext ctx = context(APP_A, AuthorizationGrantType.AUTHORIZATION_CODE, "usr_missing", Set.of("openid"));
        assertThatThrownBy(() -> customizer.customize(ctx)).isInstanceOf(OAuth2AuthenticationException.class);
    }

    @Test
    void idTokensAndTokenExchangeAreLeftAlone() {
        JwtEncodingContext idToken = JwtEncodingContext.with(JwsHeader.with(SignatureAlgorithm.RS256), JwtClaimsSet.builder().issuer("i").subject("usr_user"))
                .registeredClient(APP_A).principal(new UsernamePasswordAuthenticationToken("usr_user", null, List.of())).authorizedScopes(Set.of("openid"))
                .tokenType(new OAuth2TokenType("id_token")).authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).build();
        customizer.customize(idToken);
        assertThat(idToken.getClaims().build().getAudience()).isNullOrEmpty();
        JwtEncodingContext exchange = context(APP_A, AuthorizationGrantType.TOKEN_EXCHANGE, "usr_user", Set.of("openid"));
        customizer.customize(exchange);
        assertThat((Object) exchange.getClaims().build().getClaim("token_use")).isNull();
    }
}
