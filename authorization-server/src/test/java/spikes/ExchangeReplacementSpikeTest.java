package spikes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.nimbusds.jwt.JWTClaimsSet;
import jakarta.servlet.http.HttpServletRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2TokenExchangeAuthenticationConverter;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.web.authentication.AuthenticationConverter;

/**
 * SPIKE 2 (throwaway, T024): replace the token-exchange converter and provider on the standard token endpoint,
 * reuse the framework's token generator, and confirm the framework default still adds cnf for our grant token.
 */
@SpringBootTest(classes = ExchangeReplacementSpikeTest.Config.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.ssl.key-store=file:../infrastructure/certificates/out/auth/public.p12",
        "server.ssl.key-store-password=${KEYSTORE_PASSWORD}", "server.ssl.key-store-type=PKCS12", "server.ssl.key-alias=auth-public",
        "spring.main.banner-mode=off"})
class ExchangeReplacementSpikeTest {

    static final String PAT = "urn:uagp:params:oauth:token-type:pat";
    static final String GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";

    @SpringBootConfiguration
    static class Config extends SpikeServerConfig {
        @Override
        protected void customize(HttpSecurity http, OAuth2AuthorizationServerConfigurer as) {
            as.tokenEndpoint(te -> te
                    .accessTokenRequestConverters(list -> {
                        list.removeIf(c -> c instanceof OAuth2TokenExchangeAuthenticationConverter);   // built-in converter out
                        list.add(0, new SpikeConverter());
                    })
                    .authenticationProviders(list -> {
                        list.removeIf(p -> p instanceof OAuth2TokenExchangeAuthenticationProvider);    // built-in provider out
                        @SuppressWarnings("unchecked")
                        OAuth2TokenGenerator<?> gen = http.getSharedObject(OAuth2TokenGenerator.class);   // the framework's own generator
                        list.add(new SpikeProvider(gen));
                    }));
        }

        @Bean
        OAuth2TokenCustomizer<JwtEncodingContext> spikeClaims() {
            return ctx -> {
                if (AuthorizationGrantType.TOKEN_EXCHANGE.equals(ctx.getAuthorizationGrantType())
                        && ctx.getAuthorizationGrant() instanceof OAuth2TokenExchangeAuthenticationToken t) {
                    ctx.getClaims().claim("spike_handled", true);
                    if (!t.getAudiences().isEmpty()) ctx.getClaims().audience(List.copyOf(t.getAudiences()));   // audience from policy, not client_id
                }
            };
        }
    }

    static class SpikeConverter implements AuthenticationConverter {
        @Override
        public Authentication convert(HttpServletRequest request) {
            if (!GRANT.equals(request.getParameter("grant_type"))) return null;
            String subject = request.getParameter("subject_token");
            if (subject == null || subject.isBlank())
                throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST, "subject_token", null));
            String[] aud = request.getParameterValues("audience");
            return new OAuth2TokenExchangeAuthenticationToken("urn:ietf:params:oauth:token-type:access_token", subject,
                    request.getParameter("subject_token_type"), SecurityContextHolder.getContext().getAuthentication(), null, null,
                    Set.of(), aud == null ? Set.of() : Set.of(aud), Set.of("spike"), Map.of());
        }
    }

    static class SpikeProvider implements AuthenticationProvider {
        final OAuth2TokenGenerator<?> generator;
        SpikeProvider(OAuth2TokenGenerator<?> g) { this.generator = g; }
        @Override
        public Authentication authenticate(Authentication a) throws AuthenticationException {
            OAuth2TokenExchangeAuthenticationToken ex = (OAuth2TokenExchangeAuthenticationToken) a;
            OAuth2ClientAuthenticationToken client = (OAuth2ClientAuthenticationToken) ex.getPrincipal();
            OAuth2TokenContext ctx = DefaultOAuth2TokenContext.builder().registeredClient(client.getRegisteredClient())
                    .principal(new UsernamePasswordAuthenticationToken("usr_spike", null, List.of()))
                    .authorizationServerContext(AuthorizationServerContextHolder.getContext())
                    .authorizedScopes(ex.getScopes()).tokenType(OAuth2TokenType.ACCESS_TOKEN)
                    .authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE).authorizationGrant(ex).build();
            Object token = generator.generate(ctx);
            Jwt jwt = (Jwt) token;
            OAuth2AccessToken at = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, jwt.getTokenValue(), jwt.getIssuedAt(), jwt.getExpiresAt(), ex.getScopes());
            return new OAuth2AccessTokenAuthenticationToken(client.getRegisteredClient(), client, at, null,
                    Map.of("issued_token_type", "urn:ietf:params:oauth:token-type:access_token"));
        }
        @Override public boolean supports(Class<?> c) { return OAuth2TokenExchangeAuthenticationToken.class.isAssignableFrom(c); }
    }

    @Autowired ServletWebServerApplicationContext web;

    @BeforeAll
    static void need() { assumeTrue(SpikeSupport.certificatesAvailable(), "certificates or KEYSTORE_PASSWORD missing"); }

    String priv() { return "https://auth.uagp.internal:" + SpikeServerConfig.PRIVATE.get().getLocalPort() + "/oauth2/token"; }

    HttpResponse<String> exchange(String body) throws Exception {
        return SpikeSupport.form(SpikeSupport.client("tests/api-gateway.p12", null), priv(), "grant_type=" + GRANT + "&client_id=api-gateway&" + body);
    }

    @Test
    void anUnknownSubjectTokenTypeReachesOurConverterAndOurProviderIssuesTheToken() throws Exception {
        HttpResponse<String> r = exchange("subject_token=pat_example&subject_token_type=" + PAT + "&audience=service-b");
        assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
        assertThat(SpikeSupport.field(r.body(), "issued_token_type")).isEqualTo("urn:ietf:params:oauth:token-type:access_token");
        JWTClaimsSet c = SpikeSupport.claims(SpikeSupport.field(r.body(), "access_token"));
        assertThat(c.getBooleanClaim("spike_handled")).isTrue();
        assertThat(c.getAudience()).containsExactly("service-b");                 // not the default client_id audience
        assertThat(c.getIssuer()).isEqualTo("https://auth.uagp.test:9000");
        System.out.println("SPIKE2 custom type reached our converter; aud=" + c.getAudience() + " iss=" + c.getIssuer());
    }

    @Test
    void theBuiltInProviderIsNotReachable() throws Exception {
        // The built-in provider would answer invalid_grant for a subject token it cannot find in its store.
        HttpResponse<String> r = exchange("subject_token=not-a-token-in-any-store&subject_token_type=urn:ietf:params:oauth:token-type:access_token&audience=service-a");
        assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
        assertThat(SpikeSupport.claims(SpikeSupport.field(r.body(), "access_token")).getBooleanClaim("spike_handled")).isTrue();
        System.out.println("SPIKE2 built-in provider unreachable: a token the built-in would reject (invalid_grant) was handled by ours");
    }

    @Test
    void theFrameworkDefaultStillAddsTheCertificateConfirmationClaim() throws Exception {
        HttpResponse<String> r = exchange("subject_token=pat_example&subject_token_type=" + PAT + "&audience=service-b");
        JWTClaimsSet c = SpikeSupport.claims(SpikeSupport.field(r.body(), "access_token"));
        Map<String, Object> cnf = c.getJSONObjectClaim("cnf");
        assertThat(cnf).as("cnf claim").isNotNull();
        assertThat(cnf.get("x5t#S256")).isEqualTo(SpikeSupport.thumbprint("tests/api-gateway.p12", "api-gateway"));
        System.out.println("SPIKE2 cnf.x5t#S256 equals the client certificate thumbprint: " + cnf.get("x5t#S256"));
    }

    @Test
    void ourConverterOwnsTheErrorCodes() throws Exception {
        HttpResponse<String> r = exchange("subject_token_type=" + PAT);
        assertThat(r.statusCode()).isEqualTo(400);
        assertThat(SpikeSupport.field(r.body(), "error")).isEqualTo("invalid_request");
    }
}
