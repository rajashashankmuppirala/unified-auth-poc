package com.shashank.unifiedauth.gateway.security.bff;

import java.time.Clock;
import java.time.Duration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.restclient.RestTemplateBuilder;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.RestClientRefreshTokenTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenDecoderFactory;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenValidator;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoderFactory;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.MappedJwtClaimSetConverter;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.web.client.RestClient;

/**
 * The Gateway as a CONFIDENTIAL OAuth client (T157, FR-040): Authorization Code with PKCE (always, even though a secret exists), explicit endpoints (nothing fetched at
 * start), every call to the Authorization Server over the trusted SSL bundle with hostname verification, tokens kept in the session's authorized-client record.
 * Exists only when {@code uagp.bff.enabled=true}.
 */
@Configuration
@ConditionalOnProperty(prefix = "uagp.bff", name = "enabled", havingValue = "true")
@EnableConfigurationProperties(BffProperties.class)
public class BffOAuthConfig {

    @Bean
    Clock bffClock() { return Clock.systemUTC(); }

    @Bean
    ClientRegistrationRepository bffClientRegistrations(BffProperties p) {
        if (p.clientSecret().isBlank()) throw new IllegalStateException("BFF mode needs the confidential client's secret (BFF_CLIENT_SECRET). Run scripts/setup.sh.");
        ClientRegistration r = ClientRegistration.withRegistrationId(p.registrationId()).clientName("Gateway BFF").clientId(p.clientId()).clientSecret(p.clientSecret())
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC).authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri(p.publicBase() + "/login/oauth2/code/{registrationId}").scope(p.scopes()).authorizationUri(p.authorizationUri()).tokenUri(p.tokenUri())
                .jwkSetUri(p.jwkSetUri()).issuerUri(p.issuer()).userNameAttributeName("sub").build();
        return new InMemoryClientRegistrationRepository(r);
    }

    @Bean
    OAuth2AuthorizedClientRepository bffAuthorizedClients() { return new HttpSessionOAuth2AuthorizedClientRepository(); }   // server-side, per session

    private RestClient authorizationServerClient(BffProperties p, SslBundles bundles) {
        var settings = p.sslBundle().isBlank() ? HttpClientSettings.defaults().withTimeouts(Duration.ofSeconds(2), Duration.ofSeconds(5))
                : HttpClientSettings.ofSslBundle(bundles.getBundle(p.sslBundle())).withTimeouts(Duration.ofSeconds(2), Duration.ofSeconds(5));
        return RestClient.builder().requestFactory(ClientHttpRequestFactoryBuilder.detect().build(settings))
                .configureMessageConverters(c -> c.addCustomConverter(new FormHttpMessageConverter()).addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
                .defaultStatusHandler(new OAuth2ErrorResponseErrorHandler()).build();
    }

    @Bean
    RestClient bffAuthorizationServerRestClient(BffProperties p, SslBundles bundles) { return authorizationServerClient(p, bundles); }

    @Bean
    OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> bffCodeTokenClient(RestClient bffAuthorizationServerRestClient) {
        var c = new RestClientAuthorizationCodeTokenResponseClient();
        c.setRestClient(bffAuthorizationServerRestClient);
        return c;
    }

    @Bean
    OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest> bffRefreshTokenClient(RestClient bffAuthorizationServerRestClient) {
        var c = new RestClientRefreshTokenTokenResponseClient();
        c.setRestClient(bffAuthorizationServerRestClient);
        return c;
    }

    /** the Authorization Server's ID token: signature from its keys over the trusted bundle, issuer, audience, expiry, nonce */
    @Bean
    JwtDecoderFactory<ClientRegistration> bffIdTokenDecoderFactory(BffProperties p, SslBundles bundles, RestTemplateBuilder restTemplates) {
        RestTemplateBuilder b = restTemplates.connectTimeout(Duration.ofSeconds(2)).readTimeout(Duration.ofSeconds(5));
        if (!p.sslBundle().isBlank()) b = b.sslBundle(bundles.getBundle(p.sslBundle()));
        var rest = b.build();
        return registration -> {
            NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(registration.getProviderDetails().getJwkSetUri()).jwsAlgorithm(SignatureAlgorithm.RS256).restOperations(rest).build();
            decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(new JwtTimestampValidator(), new OidcIdTokenValidator(registration)));
            decoder.setClaimSetConverter(MappedJwtClaimSetConverter.withDefaults(OidcIdTokenDecoderFactory.createDefaultClaimTypeConverters()));
            return decoder;
        };
    }

    /** authorization code (server side) plus refresh-token renewal 30 seconds before expiry; refresh tokens rotate at the Authorization Server */
    @Bean
    OAuth2AuthorizedClientManager bffAuthorizedClientManager(ClientRegistrationRepository registrations, OAuth2AuthorizedClientRepository clients,
                                                             OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest> refresh) {
        OAuth2AuthorizedClientProvider provider = OAuth2AuthorizedClientProviderBuilder.builder().authorizationCode()
                .refreshToken(r -> r.accessTokenResponseClient(refresh).clockSkew(Duration.ofSeconds(30))).build();
        var manager = new DefaultOAuth2AuthorizedClientManager(registrations, clients);
        manager.setAuthorizedClientProvider(provider);
        return manager;
    }

    @Bean
    BffSessionService bffSessionService(BffProperties p, OAuth2AuthorizedClientManager manager, OAuth2AuthorizedClientRepository clients) { return new BffSessionService(p, manager, clients); }

    @Bean
    BffSessionPolicy bffSessionPolicy(BffProperties p, Clock bffClock) { return new BffSessionPolicy(p.absoluteTimeout(), bffClock); }

    @Bean
    BffLogoutTickets bffLogoutTickets(Clock bffClock) { return new BffLogoutTickets(bffClock); }
}
