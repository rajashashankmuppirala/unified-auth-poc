package com.shashank.unifiedauth.authserver.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.shashank.unifiedauth.authserver.config.FederationConfig;
import com.shashank.unifiedauth.authserver.config.LoginEntryPoint;
import com.shashank.unifiedauth.authserver.config.UagpProperties;
import com.shashank.unifiedauth.authserver.config.UniformFailureHandler;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabase;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;

class FederationWiringTest {

    static final String KC = "https://idp.uagp.test:8444/realms/uagp";
    EmbeddedDatabase db; UserRepository users; FederatedLoginSuccessHandler handler;
    org.springframework.security.core.session.SessionRegistryImpl sessions = new org.springframework.security.core.session.SessionRegistryImpl();

    static UagpProperties props() {
        var provider = new UagpProperties.Provider("Keycloak", KC, "uagp-authorization-server", "KEYCLOAK_AS_CLIENT_SECRET", KC + "/protocol/openid-connect/auth",
                KC + "/protocol/openid-connect/token", KC + "/protocol/openid-connect/certs", null, "server-ca");
        return new UagpProperties(null, Map.of(), null, null, null, new UagpProperties.Federation(null, Map.of("keycloak", provider)), null);
    }

    @BeforeEach
    void setUp() {
        db = RepositoryTestSupport.newDatabase();
        var jdbc = RepositoryTestSupport.client(db); var tm = new DataSourceTransactionManager(db);
        users = new UserRepository(jdbc, tm);
        var service = new FederatedIdentityService(users, new FederatedIdentityRepository(jdbc), props(), tm);
        handler = new FederatedLoginSuccessHandler(service, new LocalUserDetailsService(users), new UniformFailureHandler(), sessions);
        SecurityContextHolder.clearContext();
    }

    @AfterEach
    void tearDown() { db.shutdown(); SecurityContextHolder.clearContext(); }

    @Test
    void theProviderIssuerBecomesATrustedIssuerAutomatically() {
        assertThat(props().federation().trustedIssuers()).containsExactly(KC);
    }

    @Test
    void registrationUsesExplicitEndpointsAndTheSecretFromTheEnvironment() {
        ClientRegistrationRepository repo = new FederationConfig().clientRegistrationRepository(props(), new MockEnvironment().withProperty("KEYCLOAK_AS_CLIENT_SECRET", "s3cr3t-for-test"));
        ClientRegistration r = repo.findByRegistrationId("keycloak");
        assertThat(r.getClientSecret()).isEqualTo("s3cr3t-for-test");
        assertThat(r.getProviderDetails().getIssuerUri()).isEqualTo(KC);
        assertThat(r.getProviderDetails().getTokenUri()).startsWith(KC);
        assertThat(r.getScopes()).containsExactlyInAnyOrder("openid", "profile", "email");
        assertThat(r.getRedirectUri()).isEqualTo("{baseUrl}/login/oauth2/code/{registrationId}");
        assertThat(r.getClientAuthenticationMethod().getValue()).isEqualTo("client_secret_basic");
    }

    @Test
    void aMissingUpstreamSecretStopsStartup() {
        assertThatThrownBy(() -> new FederationConfig().clientRegistrationRepository(props(), new MockEnvironment())).isInstanceOf(IllegalStateException.class).hasMessageContaining("KEYCLOAK_AS_CLIENT_SECRET");
    }

    @Test
    void theIdpHintOnlySelectsAConfiguredProvider() throws Exception {
        LoginEntryPoint entry = new LoginEntryPoint(Set.of("keycloak"));
        assertThat(redirect(entry, "keycloak")).isEqualTo("/oauth2/authorization/keycloak");
        assertThat(redirect(entry, "evil")).isEqualTo("/login");
        assertThat(redirect(entry, "//evil.example")).isEqualTo("/login");
        assertThat(redirect(entry, null)).isEqualTo("/login");
        assertThat(redirect(new LoginEntryPoint(Set.of()), "keycloak")).as("no provider configured").isEqualTo("/login");
    }

    private static String redirect(LoginEntryPoint entry, String idp) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/oauth2/authorize");
        if (idp != null) req.setParameter("idp", idp);
        MockHttpServletResponse res = new MockHttpServletResponse();
        entry.commence(req, res, new InsufficientAuthenticationException("x"));
        return res.getRedirectedUrl();
    }

    @Test
    void upstreamTokensAreNeverKept() {
        var repo = new DiscardingAuthorizedClientRepository();
        repo.saveAuthorizedClient(null, null, null, null);
        assertThat((Object) repo.loadAuthorizedClient("keycloak", null, null)).isNull();
    }

    private static OAuth2AuthenticationToken upstream(String issuer, String sub, String name, String email) {
        OidcIdToken id = OidcIdToken.withTokenValue("upstream-token-value").issuer(issuer).subject(sub).claim("name", name).claim("email", email)
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
        return new OAuth2AuthenticationToken(new DefaultOidcUser(List.of(new SimpleGrantedAuthority("ROLE_SUPERADMIN")), id), List.of(new SimpleGrantedAuthority("ROLE_SUPERADMIN")), "keycloak");
    }

    @Test
    void afterFederatedLoginThePrincipalIsTheSameKindAsALocalLoginAndUpstreamRolesAreIgnored() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest(); MockHttpServletResponse res = new MockHttpServletResponse();
        handler.onAuthenticationSuccess(req, res, upstream(KC, "sub-erin", "Erin Example", "shared.person@uagp.example"));
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        assertThat(a).isInstanceOf(UsernamePasswordAuthenticationToken.class);
        assertThat(a.getName()).startsWith("usr_");
        assertThat(a.getAuthorities()).extracting(Object::toString).anyMatch(x -> x.equals("ROLE_VIEWER")).noneMatch(x -> x.contains("SUPERADMIN"));
        assertThat(a.getAuthorities()).as("auth_time source").anyMatch(x -> x.getAuthority().equals("FACTOR_AUTHORIZATION_CODE"));
        assertThat(users.rolesOf(a.getName())).containsExactly("VIEWER");
        assertThat(req.getSession().getAttribute(FederatedLoginSuccessHandler.UPSTREAM_ID_TOKEN)).isNotNull();
        assertThat(sessions.getAllSessions(a.getPrincipal(), false)).as("the session is registered under the local principal so auth_time can be found").hasSize(1);
    }

    @Test
    void anUntrustedIssuerIsRefusedWithTheUniformFailureAndNoSession() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest(); MockHttpServletResponse res = new MockHttpServletResponse();
        handler.onAuthenticationSuccess(req, res, upstream("https://rogue.example/realms/uagp", "sub-x", "X", null));
        assertThat(res.getRedirectedUrl()).isEqualTo("/login?error");
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        assertThat(users.count()).isZero();
    }
}
