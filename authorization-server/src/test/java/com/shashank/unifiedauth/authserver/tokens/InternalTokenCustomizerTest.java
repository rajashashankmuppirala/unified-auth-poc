package com.shashank.unifiedauth.authserver.tokens;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.authserver.exchange.ExchangeDecision;
import com.shashank.unifiedauth.authserver.exchange.ExchangeProperties;
import com.shashank.unifiedauth.authserver.exchange.ResolvedSubject;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;

/** T056: profiles C and D come only from the validated decision. */
class InternalTokenCustomizerTest {

    static final Instant EXP = Instant.parse("2026-12-09T12:02:00Z");
    final InternalTokenCustomizer customizer = new InternalTokenCustomizer(new ExchangeProperties(List.of(), List.of(new ExchangeProperties.MachineCall("service-a", "service-b", List.of("report:system"))), 120));
    final RegisteredClient gateway = RegisteredClient.withId("g").clientId("api-gateway").clientAuthenticationMethod(ClientAuthenticationMethod.TLS_CLIENT_AUTH).authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE).scope("x").build();
    final RegisteredClient serviceA = RegisteredClient.withId("a").clientId("service-a").clientAuthenticationMethod(ClientAuthenticationMethod.TLS_CLIENT_AUTH).authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE).scope("report:system").build();

    JwtEncodingContext exchange(ResolvedSubject s, String aud, Set<String> scopes) {
        var decision = new ExchangeDecision(aud, scopes, s, "api-gateway", EXP);
        var client = new OAuth2ClientAuthenticationToken(gateway, ClientAuthenticationMethod.TLS_CLIENT_AUTH, null);
        var grant = new OAuth2TokenExchangeAuthenticationToken("urn:ietf:params:oauth:token-type:access_token", "t", "urn:ietf:params:oauth:token-type:access_token", client, null, null, Set.of(), Set.of(aud), scopes, Map.of(ExchangeDecision.KEY, decision));
        return JwtEncodingContext.with(JwsHeader.with(SignatureAlgorithm.RS256), JwtClaimsSet.builder().subject(s.principalId())).registeredClient(gateway)
                .principal(new UsernamePasswordAuthenticationToken(s.principalId(), null, List.of())).authorizedScopes(scopes).tokenType(OAuth2TokenType.ACCESS_TOKEN)
                .authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE).authorizationGrant(grant).build();
    }

    @Test
    void profileCForAUser() {
        var ctx = exchange(new ResolvedSubject(ResolvedSubject.Kind.OAUTH, "usr_1", false, "spa-app-a", "auth-1", "interactive", Set.of("project:read"), List.of("USER"), EXP), "service-a", new LinkedHashSet<>(List.of("project:read")));
        customizer.customize(ctx);
        var c = ctx.getClaims().build();
        assertThat(ctx.getJwsHeader().build().getType()).isEqualTo("at+jwt");
        assertThat(c.getAudience()).containsExactly("service-a");
        assertThat(c.getSubject()).isEqualTo("usr_1");
        assertThat((String) c.getClaim("client_id")).isEqualTo("api-gateway");
        assertThat((String) c.getClaim("token_use")).isEqualTo("internal");
        assertThat((String) c.getClaim("principal_type")).isEqualTo("user");
        assertThat((String) c.getClaim("origin_client_id")).isEqualTo("spa-app-a");
        assertThat((String) c.getClaim("source_type")).isEqualTo("oauth");
        assertThat((String) c.getClaim("source_ref")).isEqualTo("auth-1");
        assertThat((String) c.getClaim("auth_method")).isEqualTo("interactive");
        assertThat((List<String>) c.getClaim("roles")).containsExactly("USER");
        assertThat((Map<String, Object>) c.getClaim("act")).containsEntry("sub", "api-gateway");
        assertThat(c.getExpiresAt()).isEqualTo(EXP);
    }

    @Test
    void profileDForAMachineHasNoRoles() {
        var ctx = exchange(new ResolvedSubject(ResolvedSubject.Kind.OAUTH, "external-automation-client", true, "external-automation-client", "auth-2", "client_credentials", Set.of("report:read"), List.of(), EXP), "service-b", Set.of("report:read"));
        customizer.customize(ctx);
        var c = ctx.getClaims().build();
        assertThat(c.getSubject()).isEqualTo("external-automation-client");
        assertThat((String) c.getClaim("principal_type")).isEqualTo("machine");
        assertThat(c.<Object>getClaim("roles")).isNull();
        assertThat((String) c.getClaim("auth_method")).isEqualTo("client_credentials");
    }

    @Test
    void aPatSourceIsMarkedAsSuchAndOriginIsTheLiteralPat() {
        var ctx = exchange(new ResolvedSubject(ResolvedSubject.Kind.PAT, "usr_1", false, "pat", "patid_1", "pat", Set.of("project:read"), List.of("USER"), EXP), "service-a", Set.of("project:read"));
        customizer.customize(ctx);
        var c = ctx.getClaims().build();
        assertThat((String) c.getClaim("origin_client_id")).isEqualTo("pat");
        assertThat((String) c.getClaim("source_type")).isEqualTo("pat");
        assertThat((String) c.getClaim("auth_method")).isEqualTo("pat");
    }

    @Test
    void anExchangeWithoutAValidatedDecisionCannotProduceAToken() {
        var client = new OAuth2ClientAuthenticationToken(gateway, ClientAuthenticationMethod.TLS_CLIENT_AUTH, null);
        var grant = new OAuth2TokenExchangeAuthenticationToken("urn:ietf:params:oauth:token-type:access_token", "t", "urn:ietf:params:oauth:token-type:access_token", client, null, null, Set.of(), Set.of("service-a"), Set.of("project:read"), Map.of());
        var ctx = JwtEncodingContext.with(JwsHeader.with(SignatureAlgorithm.RS256), JwtClaimsSet.builder().subject("x")).registeredClient(gateway)
                .principal(new UsernamePasswordAuthenticationToken("x", null, List.of())).tokenType(OAuth2TokenType.ACCESS_TOKEN).authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE).authorizationGrant(grant).build();
        assertThatThrownBy(() -> customizer.customize(ctx)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void internalClientCredentialsGetProfileDWithTheRegisteredAudience() {
        var ctx = JwtEncodingContext.with(JwsHeader.with(SignatureAlgorithm.RS256), JwtClaimsSet.builder().subject("service-a")).registeredClient(serviceA)
                .principal(new UsernamePasswordAuthenticationToken("service-a", null, List.of())).authorizedScopes(Set.of("report:system")).tokenType(OAuth2TokenType.ACCESS_TOKEN)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).build();
        customizer.customize(ctx);
        var c = ctx.getClaims().build();
        assertThat(c.getAudience()).containsExactly("service-b");
        assertThat((String) c.getClaim("token_use")).isEqualTo("internal");
        assertThat((String) c.getClaim("source_type")).isEqualTo("client_credentials");
        assertThat(c.<Object>getClaim("act")).as("no actor for an independent machine call").isNull();
        assertThat((List<String>) c.getClaim("scope")).containsExactly("report:system");
    }
}
