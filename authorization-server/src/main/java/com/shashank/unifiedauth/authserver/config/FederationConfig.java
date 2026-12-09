package com.shashank.unifiedauth.authserver.config;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.restclient.RestTemplateBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenDecoderFactory;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenValidator;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoderFactory;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.MappedJwtClaimSetConverter;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.web.client.RestClient;

/**
 * Upstream federated OIDC login (T041, FR-005). Active only when a provider is configured. Registrations come from explicit
 * endpoints so nothing is fetched at startup; every call to the provider (token exchange and key fetch) goes through a
 * dedicated SSL bundle that trusts the server CA with hostname verification, never a JVM-wide trust change.
 * Upstream tokens are validated here and then discarded; they are never forwarded or stored.
 */
@Configuration
@ConditionalOnProperty(prefix = "uagp.federation.providers.keycloak", name = "issuer")
public class FederationConfig {

    @Bean
    public ClientRegistrationRepository clientRegistrationRepository(UagpProperties props, Environment env) {
        List<ClientRegistration> registrations = new ArrayList<>();
        for (Map.Entry<String, UagpProperties.Provider> e : props.federation().providers().entrySet()) {
            UagpProperties.Provider p = e.getValue();
            String secret = env.getProperty(p.secretProperty() == null ? "" : p.secretProperty());
            if (secret == null || secret.isBlank()) throw new IllegalStateException("Upstream client secret '" + p.secretProperty() + "' is not set. Run scripts/setup.sh.");
            registrations.add(ClientRegistration.withRegistrationId(e.getKey()).clientName(p.name() == null ? e.getKey() : p.name())
                    .clientId(p.clientId()).clientSecret(secret).clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                    .scope(p.scopes()).authorizationUri(p.authorizationUri()).tokenUri(p.tokenUri()).jwkSetUri(p.jwkSetUri()).issuerUri(p.issuer())
                    .userNameAttributeName("sub").build());
        }
        if (registrations.isEmpty()) throw new IllegalStateException("No upstream provider configured");
        return new InMemoryClientRegistrationRepository(registrations);
    }

    @Bean
    OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> upstreamTokenClient(UagpProperties props, SslBundles bundles) {
        RestClient client = RestClient.builder()
                .requestFactory(ClientHttpRequestFactoryBuilder.detect().build(HttpClientSettings.ofSslBundle(bundles.getBundle(bundleName(props))).withTimeouts(Duration.ofSeconds(2), Duration.ofSeconds(5))))
                .configureMessageConverters(c -> c.addCustomConverter(new FormHttpMessageConverter()).addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
                .defaultStatusHandler(new OAuth2ErrorResponseErrorHandler()).build();
        RestClientAuthorizationCodeTokenResponseClient tokens = new RestClientAuthorizationCodeTokenResponseClient();
        tokens.setRestClient(client);
        return tokens;
    }

    /** ID token verification: signature from the provider's keys (fetched over the trusted bundle), issuer, audience, expiry, nonce. */
    @Bean
    JwtDecoderFactory<ClientRegistration> upstreamIdTokenDecoderFactory(UagpProperties props, SslBundles bundles, RestTemplateBuilder restTemplates) {
        var rest = restTemplates.sslBundle(bundles.getBundle(bundleName(props))).connectTimeout(Duration.ofSeconds(2)).readTimeout(Duration.ofSeconds(5)).build();
        return registration -> {
            NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(registration.getProviderDetails().getJwkSetUri())
                    .jwsAlgorithm(SignatureAlgorithm.RS256).restOperations(rest).build();
            decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(new JwtTimestampValidator(), new OidcIdTokenValidator(registration)));
            decoder.setClaimSetConverter(MappedJwtClaimSetConverter.withDefaults(OidcIdTokenDecoderFactory.createDefaultClaimTypeConverters()));
            return decoder;
        };
    }

    private static String bundleName(UagpProperties props) {
        return props.federation().providers().values().stream().map(UagpProperties.Provider::sslBundle).filter(b -> b != null && !b.isBlank()).findFirst()
                .orElseThrow(() -> new IllegalStateException("uagp.federation.providers.*.ssl-bundle must name an SSL bundle that trusts the provider"));
    }
}
