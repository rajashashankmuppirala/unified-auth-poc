package com.shashank.unifiedauth.authserver.clients;

import com.shashank.unifiedauth.authserver.config.UagpProperties;
import java.time.Duration;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;

/**
 * Registers the OAuth clients from typed configuration (T031). Client permissions are separate from user
 * permissions: a client may only ever request what its registration lists (docs/architecture/matrices.md).
 */
@Component
public class ClientRegistrationSeeder implements org.springframework.beans.factory.SmartInitializingSingleton {

    private static final Logger log = LoggerFactory.getLogger(ClientRegistrationSeeder.class);

    private final UagpProperties props;
    private final RegisteredClientRepository repository;
    private final PasswordEncoder encoder;
    private final Environment env;

    public ClientRegistrationSeeder(UagpProperties props, RegisteredClientRepository repository, PasswordEncoder encoder, Environment env) {
        this.props = props;
        this.repository = repository;
        this.encoder = encoder;
        this.env = env;
    }

    /**
     * Runs while the context is still being built, BEFORE the web server starts listening, so the server never accepts a request while its users or
     * client registrations are missing (found by the outage test: a restart answered early and failed closed until seeding finished).
     */
    @Override
    public void afterSingletonsInstantiated() { run(null); }

    public void run(ApplicationArguments args) {
        for (Map.Entry<String, UagpProperties.Client> e : props.clients().entrySet()) {
            String clientId = e.getKey();
            UagpProperties.Client c = e.getValue();
            String encodedSecret = null;
            if (ClientAuthenticationMethod.CLIENT_SECRET_BASIC.getValue().equals(c.authMethod())) {
                String raw = env.getProperty(c.secretProperty() == null ? "" : c.secretProperty());
                if (raw == null || raw.isBlank()) {
                    throw new IllegalStateException("Client secret '" + c.secretProperty() + "' for " + clientId + " is not set. Run scripts/setup.sh.");
                }
                RegisteredClient existing = repository.findByClientId(clientId);
                encodedSecret = existing != null && existing.getClientSecret() != null && encoder.matches(raw, existing.getClientSecret())
                        ? existing.getClientSecret() : encoder.encode(raw);
            }
            repository.save(toRegisteredClient(clientId, c, encodedSecret, props.certificateBinding().enabled()));
        }
        log.info("Registered {} OAuth clients", props.clients().size());
    }

    /** Pure conversion, used by the matrix test as well. */
    public static RegisteredClient toRegisteredClient(String clientId, UagpProperties.Client c, String encodedSecret, boolean bindingOn) {
        RegisteredClient.Builder b = RegisteredClient.withId(clientId).clientId(clientId).clientName(c.name() == null ? clientId : c.name());
        b.clientAuthenticationMethod(method(c.authMethod()));
        if (encodedSecret != null) b.clientSecret(encodedSecret);
        for (String g : c.grants()) b.authorizationGrantType(grant(g));
        c.redirectUris().forEach(b::redirectUri);
        c.postLogoutRedirectUris().forEach(b::postLogoutRedirectUri);
        c.scopes().forEach(b::scope);
        ClientSettings.Builder cs = ClientSettings.builder().requireProofKey(c.requireProofKey()).requireAuthorizationConsent(false);
        if (c.subjectDn() != null) cs.x509CertificateSubjectDN(c.subjectDn());
        TokenSettings.Builder ts = TokenSettings.builder().accessTokenFormat(OAuth2TokenFormat.SELF_CONTAINED)
                .accessTokenTimeToLive(c.accessTokenTtl() == null ? Duration.ofSeconds(300) : c.accessTokenTtl())
                .reuseRefreshTokens(false).authorizationCodeTimeToLive(Duration.ofSeconds(60))
                .x509CertificateBoundAccessTokens(bindingOn && c.bindable());
        if (c.refreshTokenTtl() != null) ts.refreshTokenTimeToLive(c.refreshTokenTtl());
        return b.clientSettings(cs.build()).tokenSettings(ts.build()).build();
    }

    static ClientAuthenticationMethod method(String m) {
        return switch (m) {
            case "none" -> ClientAuthenticationMethod.NONE;
            case "client_secret_basic" -> ClientAuthenticationMethod.CLIENT_SECRET_BASIC;
            case "tls_client_auth" -> ClientAuthenticationMethod.TLS_CLIENT_AUTH;
            default -> throw new IllegalArgumentException("Unsupported client authentication method: " + m);
        };
    }

    static AuthorizationGrantType grant(String g) {
        return switch (g) {
            case "authorization_code" -> AuthorizationGrantType.AUTHORIZATION_CODE;
            case "client_credentials" -> AuthorizationGrantType.CLIENT_CREDENTIALS;
            case "refresh_token" -> AuthorizationGrantType.REFRESH_TOKEN;
            case "token-exchange" -> AuthorizationGrantType.TOKEN_EXCHANGE;
            default -> throw new IllegalArgumentException("Unsupported grant type: " + g);
        };
    }
}
