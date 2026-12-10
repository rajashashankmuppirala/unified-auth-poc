package com.shashank.unifiedauth.authserver.config;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** Typed, immutable Authorization Server configuration (contracts/configuration.md). Secrets are named, never stored. */
@ConfigurationProperties("uagp")
public record UagpProperties(
        @DefaultValue("https://auth.uagp.test:8443") String issuer,
        Map<String, Client> clients,
        @DefaultValue Keys keys,
        @DefaultValue CertificateBinding certificateBinding,
        @DefaultValue Cors cors,
        @DefaultValue Federation federation,
        @DefaultValue Introspection introspection) {

    public UagpProperties {
        clients = clients == null ? Map.of() : Map.copyOf(clients);
    }

    /** One OAuth client registration. authMethod is none, client_secret_basic, or tls_client_auth. */
    public record Client(String name, String authMethod, List<String> grants, List<String> redirectUris, List<String> postLogoutRedirectUris,
                         List<String> scopes, String secretProperty, String subjectDn, Duration accessTokenTtl, Duration refreshTokenTtl,
                         boolean requireProofKey, boolean bindable) {
        public Client {
            grants = grants == null ? List.of() : List.copyOf(grants);
            redirectUris = redirectUris == null ? List.of() : List.copyOf(redirectUris);
            postLogoutRedirectUris = postLogoutRedirectUris == null ? List.of() : List.copyOf(postLogoutRedirectUris);
            scopes = scopes == null ? List.of() : List.copyOf(scopes);
        }
    }

    /** Clients allowed to introspect tokens (FR-055). Everyone else is refused. */
    public record Introspection(@DefaultValue({"api-gateway"}) List<String> allowedClients) { }

    public record Keys(String file, String password) { }

    /** UAGP_BINDING: makes api-gateway and service-a tokens certificate-bound (Phase 6). */
    public record CertificateBinding(@DefaultValue("false") boolean enabled) { }

    public record Cors(@DefaultValue({"https://app-a.uagp.test:8443", "https://app-b.uagp.test:8443"}) List<String> allowedOrigins) { }

    /** Upstream providers the Authorization Server trusts, by issuer, and how to reach them. */
    public record Federation(List<String> trustedIssuers, Map<String, Provider> providers) {
        public Federation {
            providers = providers == null ? Map.of() : Map.copyOf(providers);
            java.util.LinkedHashSet<String> issuers = new java.util.LinkedHashSet<>(trustedIssuers == null ? List.of() : trustedIssuers);
            providers.values().forEach(p -> issuers.add(p.issuer()));
            trustedIssuers = List.copyOf(issuers);
        }

        /** convenience for tests and code that only needs a trusted-issuer list (a single canonical constructor keeps property binding unambiguous) */
        public static Federation trusting(List<String> trustedIssuers) {
            return new Federation(trustedIssuers, Map.of());
        }
    }

    /** One upstream OpenID Provider. Endpoints are explicit (no discovery at startup); the secret is named, never stored. */
    public record Provider(String name, String issuer, String clientId, String secretProperty, String authorizationUri, String tokenUri,
                           String jwkSetUri, List<String> scopes, String sslBundle, String endSessionUri) {
        @org.springframework.boot.context.properties.bind.ConstructorBinding
        public Provider {
            scopes = scopes == null ? List.of("openid", "profile", "email") : List.copyOf(scopes);
        }

        /** a provider without an upstream end-session endpoint */
        public Provider(String name, String issuer, String clientId, String secretProperty, String authorizationUri, String tokenUri, String jwkSetUri, List<String> scopes, String sslBundle) {
            this(name, issuer, clientId, secretProperty, authorizationUri, tokenUri, jwkSetUri, scopes, sslBundle, null);
        }
    }
}
