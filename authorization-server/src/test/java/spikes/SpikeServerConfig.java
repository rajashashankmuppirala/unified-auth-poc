package spikes;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.UUID;
import org.apache.catalina.connector.Connector;
import org.apache.coyote.http11.Http11NioProtocol;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.authorization.InMemoryOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.web.SecurityFilterChain;

/** Minimal Authorization Server with a public listener and a private listener that requires workload client certificates. */
@SpringBootConfiguration
@EnableAutoConfiguration
public class SpikeServerConfig {

    /** the private connector, so tests can read its ephemeral port */
    public static final java.util.concurrent.atomic.AtomicReference<Connector> PRIVATE = new java.util.concurrent.atomic.AtomicReference<>();

    @Bean
    WebServerFactoryCustomizer<TomcatServletWebServerFactory> privateListener() {
        return factory -> {
            Connector c = new Connector("org.apache.coyote.http11.Http11NioProtocol");
            c.setPort(0);
            c.setScheme("https");
            c.setSecure(true);
            Http11NioProtocol p = (Http11NioProtocol) c.getProtocolHandler();
            p.setSSLEnabled(true);
            SSLHostConfig h = new SSLHostConfig();
            h.setProtocols("TLSv1.3,TLSv1.2");
            h.setCertificateVerification("required");                       // private listener: client certificate required
            h.setTruststoreFile(SpikeSupport.OUT.resolve("auth/truststore-workload-ca.p12").toAbsolutePath().normalize().toString());
            h.setTruststoreType("PKCS12");
            h.setTruststorePassword(SpikeSupport.PW);
            SSLHostConfigCertificate cert = new SSLHostConfigCertificate(h, SSLHostConfigCertificate.Type.RSA);
            cert.setCertificateKeystoreFile(SpikeSupport.OUT.resolve("auth/private.p12").toAbsolutePath().normalize().toString());
            cert.setCertificateKeystoreType("PKCS12");
            cert.setCertificateKeystorePassword(SpikeSupport.PW);
            cert.setCertificateKeyAlias("auth-private");
            h.addCertificate(cert);
            p.addSslHostConfig(h);
            PRIVATE.set(c);
            factory.addAdditionalConnectors(c);
        };
    }

    @Bean
    RegisteredClientRepository clients() {
        RegisteredClient gateway = RegisteredClient.withId("1").clientId("api-gateway")
                .clientAuthenticationMethod(ClientAuthenticationMethod.TLS_CLIENT_AUTH)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE)
                .scope("spike")
                .clientSettings(ClientSettings.builder().x509CertificateSubjectDN("CN=api-gateway,OU=workload,O=uagp").build())
                .tokenSettings(TokenSettings.builder().accessTokenFormat(OAuth2TokenFormat.SELF_CONTAINED)
                        .accessTokenTimeToLive(Duration.ofSeconds(120)).x509CertificateBoundAccessTokens(true).build())
                .build();
        return new InMemoryRegisteredClientRepository(gateway);
    }

    @Bean
    OAuth2AuthorizationService authorizations() { return new InMemoryOAuth2AuthorizationService(); }

    @Bean
    AuthorizationServerSettings settings() { return AuthorizationServerSettings.builder().issuer("https://auth.uagp.test:8443").build(); }

    @Bean
    JWKSource<SecurityContext> jwks() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048);
        KeyPair kp = g.generateKeyPair();
        RSAKey k = new RSAKey.Builder((RSAPublicKey) kp.getPublic()).privateKey((RSAPrivateKey) kp.getPrivate()).keyID(UUID.randomUUID().toString()).build();
        return new ImmutableJWKSet<>(new JWKSet(k));
    }

    @Bean
    @Order(1)
    SecurityFilterChain authorizationServer(HttpSecurity http) throws Exception {
        http.oauth2AuthorizationServer(as -> {
            http.securityMatcher(as.getEndpointsMatcher());
            customize(http, as);
        }).authorizeHttpRequests(a -> a.anyRequest().authenticated());
        return http.build();
    }

    /** extension point for spike 2 */
    protected void customize(HttpSecurity http, org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer as) { }

    @SuppressWarnings("unused")
    private static void unused(Authentication a, OAuth2AccessToken t, Customizer<?> c) { }
}
