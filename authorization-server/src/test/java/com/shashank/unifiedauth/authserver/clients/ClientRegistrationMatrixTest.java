package com.shashank.unifiedauth.authserver.clients;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.authserver.config.UagpProperties;
import com.shashank.unifiedauth.authserver.identity.PermissionModel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

/** T031: every registered client has exactly the grants, scopes, authentication method, TTL, redirects, and PKCE setting of the matrix. */
class ClientRegistrationMatrixTest {

    record Row(String clientId, String type, String authMethod, Set<String> grants, String redirects, Set<String> scopes, String notes) { }

    static UagpProperties props() throws Exception {
        PropertySource<?> ps = new YamlPropertySourceLoader().load("application", new ClassPathResource("application.yaml")).get(0);
        return new Binder(ConfigurationPropertySources.from(ps)).bind("uagp", Bindable.of(UagpProperties.class)).get();
    }

    static List<Row> matrix() throws Exception {
        String text = Files.readString(Path.of("../docs/architecture/matrices.md"));
        String section = text.substring(text.indexOf("## Client registration"), text.indexOf("## Token exchange policy"));
        Map<String, Set<String>> byClient = new java.util.LinkedHashMap<>();
        List<Row> rows = new ArrayList<>();
        Matcher m = Pattern.compile("^\\| `([a-z-]+)` \\| (.*?) \\| (.*?) \\| (.*?) \\| (.*?) \\| (.*?) \\| (.*?) \\|$", Pattern.MULTILINE).matcher(section);
        while (m.find()) {
            String auth = Arrays.stream(new String[] {"none", "client_secret_basic", "tls_client_auth"}).filter(a -> m.group(2).contains("`" + a + "`")).findFirst().orElseThrow();
            Set<String> grants = Arrays.stream(m.group(3).split(",")).map(String::trim).map(g -> g.equals("token-exchange") ? "token-exchange" : g).collect(Collectors.toCollection(LinkedHashSet::new));
            rows.add(new Row(m.group(1), m.group(2), auth, grants, m.group(4).trim(), parseScopes(m.group(1), m.group(6).trim()), m.group(7)));
        }
        return rows;
    }

    static Set<String> parseScopes(String client, String cell) {
        Set<String> out = new LinkedHashSet<>();
        if (cell.equals("none")) return out;
        if (cell.equals("all user scopes")) return new LinkedHashSet<>(PermissionModel.allHumanScopes());
        if (cell.startsWith("as `spa-app-a` plus")) {
            out.addAll(List.of("openid", "profile", "project:read", "project:write", "project:admin", "report:read", "report:generate", "pat:manage", "identity:admin"));
            out.add(cell.substring(cell.indexOf("plus") + 5).trim());
            return out;
        }
        for (String t : cell.split("\\s+")) {
            if (t.equals("project:*")) out.addAll(List.of("project:read", "project:write", "project:admin")); else out.add(t);
        }
        return out;
    }

    static RegisteredClient build(UagpProperties p, String id) {
        return ClientRegistrationSeeder.toRegisteredClient(id, p.clients().get(id), "{noop}x", false);
    }

    @Test
    void theMatrixAndConfigurationListTheSameSevenClients() throws Exception {
        assertThat(matrix()).extracting(Row::clientId).containsExactlyInAnyOrderElementsOf(props().clients().keySet());
        assertThat(props().clients()).hasSize(7);
    }

    @Test
    void authenticationMethodGrantsAndScopesMatchTheMatrix() throws Exception {
        UagpProperties p = props();
        for (Row row : matrix()) {
            RegisteredClient c = build(p, row.clientId());
            assertThat(c.getClientAuthenticationMethods()).as("%s auth", row.clientId()).extracting(ClientAuthenticationMethod::getValue).containsExactly(row.authMethod());
            assertThat(c.getAuthorizationGrantTypes()).as("%s grants", row.clientId()).extracting(AuthorizationGrantType::getValue)
                    .containsExactlyInAnyOrderElementsOf(row.grants().stream().map(g -> g.equals("token-exchange") ? AuthorizationGrantType.TOKEN_EXCHANGE.getValue() : g).toList());
            assertThat(c.getScopes()).as("%s scopes", row.clientId()).containsExactlyInAnyOrderElementsOf(row.scopes());
        }
    }

    @Test
    void publicClientsHaveNoSecretAndRequireProofKeyAndExactRedirects() throws Exception {
        UagpProperties p = props();
        for (String id : List.of("spa-app-a", "spa-app-b")) {
            UagpProperties.Client cfg = p.clients().get(id);
            RegisteredClient c = ClientRegistrationSeeder.toRegisteredClient(id, cfg, null, false);
            assertThat(c.getClientSecret()).as("%s has no secret", id).isNull();
            assertThat(c.getClientSettings().isRequireProofKey()).isTrue();
            assertThat(c.getRedirectUris()).hasSize(1).allMatch(u -> u.startsWith("https://app-") && u.endsWith("/callback") && !u.contains("*"));
            assertThat(c.getAuthorizationGrantTypes()).containsExactly(AuthorizationGrantType.AUTHORIZATION_CODE);   // no refresh token grant, no exchange
        }
        assertThat(build(p, "spa-app-a").getRedirectUris()).containsExactly("https://app-a.uagp.test:8443/callback");
        assertThat(build(p, "spa-app-b").getRedirectUris()).containsExactly("https://app-b.uagp.test:8443/callback");
    }

    @Test
    void noBrowserOrAutomationClientMayExchangeTokens() throws Exception {
        UagpProperties p = props();
        for (String id : List.of("spa-app-a", "spa-app-b", "gateway-bff", "external-automation-client")) {
            assertThat(build(p, id).getAuthorizationGrantTypes()).as("%s", id).doesNotContain(AuthorizationGrantType.TOKEN_EXCHANGE);
        }
    }

    @Test
    void workloadClientsUseTlsClientAuthWithTheExactCertificateSubject() throws Exception {
        UagpProperties p = props();
        for (String id : List.of("api-gateway", "service-a", "service-b")) {
            RegisteredClient c = build(p, id);
            assertThat(c.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.TLS_CLIENT_AUTH);
            assertThat(c.getClientSettings().getX509CertificateSubjectDN()).isEqualTo("CN=" + id + ",OU=workload,O=uagp");
        }
    }

    @Test
    void tokenLifetimesAndRefreshBehaviourMatchTheMatrix() throws Exception {
        UagpProperties p = props();
        for (String id : List.of("spa-app-a", "spa-app-b", "gateway-bff", "external-automation-client")) assertThat(build(p, id).getTokenSettings().getAccessTokenTimeToLive().toSeconds()).as(id).isEqualTo(300);
        for (String id : List.of("api-gateway", "service-a", "service-b")) assertThat(build(p, id).getTokenSettings().getAccessTokenTimeToLive().toSeconds()).as(id).isEqualTo(120);
        assertThat(build(p, "gateway-bff").getTokenSettings().getRefreshTokenTimeToLive().toMinutes()).isEqualTo(30);
        assertThat(build(p, "gateway-bff").getTokenSettings().isReuseRefreshTokens()).as("refresh tokens rotate").isFalse();
    }

    @Test
    void clientsAreNotGivenEveryScopeOrGrant() throws Exception {
        UagpProperties p = props();
        assertThat(build(p, "spa-app-b").getScopes()).doesNotContain("project:read", "project:write", "pat:manage", "identity:admin");
        assertThat(build(p, "external-automation-client").getScopes()).containsExactly("report:read");
        assertThat(build(p, "service-b").getScopes()).isEmpty();
        assertThat(build(p, "external-automation-client").getAuthorizationGrantTypes()).containsExactly(AuthorizationGrantType.CLIENT_CREDENTIALS);
    }

    @Test
    void certificateBindingIsOffUnlessTheModeIsEnabledAndOnlyForBindableClients() throws Exception {
        UagpProperties p = props();
        assertThat(build(p, "api-gateway").getTokenSettings().isX509CertificateBoundAccessTokens()).isFalse();
        assertThat(ClientRegistrationSeeder.toRegisteredClient("api-gateway", p.clients().get("api-gateway"), "{noop}x", true).getTokenSettings().isX509CertificateBoundAccessTokens()).isTrue();
        assertThat(ClientRegistrationSeeder.toRegisteredClient("spa-app-a", p.clients().get("spa-app-a"), null, true).getTokenSettings().isX509CertificateBoundAccessTokens()).isFalse();
    }
}
