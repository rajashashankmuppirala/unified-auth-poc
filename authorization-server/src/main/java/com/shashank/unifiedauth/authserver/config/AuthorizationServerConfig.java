package com.shashank.unifiedauth.authserver.config;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.shashank.unifiedauth.authserver.clients.PublicClientRevocationConverter;
import com.shashank.unifiedauth.authserver.clients.PublicClientRevocationProvider;
import com.shashank.unifiedauth.authserver.identity.UserRepository;
import com.shashank.unifiedauth.authserver.keys.SigningKeyStore;
import com.shashank.unifiedauth.authserver.tokens.ScopeNarrowingAuthenticationProvider;
import com.shashank.unifiedauth.authserver.tokens.UserInfoMapper;
import java.time.Clock;
import com.shashank.unifiedauth.authserver.pat.PatIntrospectionProvider;
import com.shashank.unifiedauth.authserver.pat.PatService;
import com.shashank.unifiedauth.authserver.tokens.ExternalTokenCustomizer;
import com.shashank.unifiedauth.authserver.tokens.InternalTokenCustomizer;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import java.util.List;
import java.util.Map;
import java.util.Set;
import com.shashank.unifiedauth.authserver.exchange.ExchangeAuthenticationConverter;
import com.shashank.unifiedauth.authserver.exchange.ExchangeAuthenticationProvider;
import com.shashank.unifiedauth.authserver.exchange.ExchangePolicy;
import com.shashank.unifiedauth.authserver.exchange.ExchangeProperties;
import com.shashank.unifiedauth.authserver.exchange.InternalClientCredentialsValidator;
import com.shashank.unifiedauth.authserver.exchange.ResolvedSubject;
import com.shashank.unifiedauth.authserver.exchange.SubjectResolver;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2TokenExchangeAuthenticationConverter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.JwtTypeValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationProvider;
import com.shashank.unifiedauth.authserver.clients.IntrospectionClientPolicy;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.web.cors.CorsConfigurationSource;

/**
 * Chain 1: the OAuth 2.0 / OIDC protocol endpoints (T032, T038, T039, T042, T043). Authorization Code with PKCE (S256 only,
 * required for public clients, exact redirect URIs), OIDC discovery and UserInfo, client credentials, introspection,
 * revocation, and the one public-client revocation extension. Uses the framework's own providers wherever it has one.
 */
@Configuration
public class AuthorizationServerConfig {

    /** Only requests that explicitly prefer HTML go to the login page; wildcard with a wildcard Accept header (curl, SDKs) get a plain 401 instead of a redirect. */
    private static MediaTypeRequestMatcher browserRequests() {
        MediaTypeRequestMatcher matcher = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
        matcher.setIgnoredMediaTypes(Set.of(MediaType.ALL));
        return matcher;
    }

    /**
     * The framework resolves ONE {@code OAuth2TokenCustomizer<JwtEncodingContext>} bean and silently ignores the rest when there are several,
     * so the external and internal profiles are composed into a single bean here. Each applies only to its own grants.
     */
    @Bean
    OAuth2TokenCustomizer<JwtEncodingContext> tokenCustomizer(UserRepository users, ExchangeProperties exchange) {
        ExternalTokenCustomizer external = new ExternalTokenCustomizer(users);
        InternalTokenCustomizer internal = new InternalTokenCustomizer(exchange);
        return ctx -> { external.customize(ctx); internal.customize(ctx); };
    }

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    /** RFC 8705 §5: where mutual-TLS clients should send their requests. The issuer itself is unchanged. */
    private static Map<String, String> mtlsAliases(ListenerProperties p) {
        String base = "https://" + p.privateHost() + ":" + p.privatePort();
        return Map.of("token_endpoint", base + "/oauth2/token", "introspection_endpoint", base + "/oauth2/introspect");
    }

    @Bean
    AuthorizationServerSettings authorizationServerSettings(UagpProperties props) {
        return AuthorizationServerSettings.builder().issuer(props.issuer()).build();     // one canonical issuer for every caller
    }

    @Bean
    JWKSource<SecurityContext> jwkSource(SigningKeyStore keys) {
        return keys.jwkSource();
    }

    /**
     * Decoder for the UserInfo endpoint. Accepts only our own access tokens: RS256 from our key, header typ "at+jwt"
     * (an ID token, typ "JWT", is refused), the configured issuer, and token_use "external".
     */
    @Bean
    JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource, UagpProperties props) {
        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(new JOSEObjectType("at+jwt")));
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, jwkSource));
        NimbusJwtDecoder decoder = new NimbusJwtDecoder(processor);
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(new JwtTimestampValidator(), new JwtIssuerValidator(props.issuer()),
                new JwtTypeValidator("at+jwt"), new JwtClaimValidator<String>("token_use", "external"::equals)));
        return decoder;
    }

    @Bean
    @Order(1)
    SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http, UserRepository users, RegisteredClientRepository clients,
                                                               UserInfoMapper userInfoMapper, CorsConfigurationSource cors, Set<String> federationRegistrationIds,
                                                               AuthorizationServerSettings settings, UagpProperties props, ListenerGuard listeners, ListenerProperties listenerProps,
                                                               ExchangeProperties exchangeProps, ExchangePolicy exchangePolicy, List<SubjectResolver> resolvers, Clock clock, PatService patService,
                                                               com.shashank.unifiedauth.authserver.logout.FederatedLogoutHandler logoutHandler,
                                                               com.shashank.unifiedauth.authserver.exchange.OAuthSubjectResolver oauthResolver) throws Exception {
        http.oauth2AuthorizationServer(as -> {
            http.securityMatcher(as.getEndpointsMatcher());
            as.oidc(oidc -> oidc.userInfoEndpoint(userInfo -> userInfo.userInfoMapper(userInfoMapper))
                .logoutEndpoint(logout -> logout
                    .logoutRequestConverters(list -> list.add(0, logoutHandler.upstreamHintCapture()))      // remember the upstream hint BEFORE the session ends
                    .logoutResponseHandler(logoutHandler))
                .providerConfigurationEndpoint(pc -> pc.providerConfigurationCustomizer(b -> b.claim("mtls_endpoint_aliases", mtlsAliases(listenerProps)))))
              .authorizationServerMetadataEndpoint(m -> m.authorizationServerMetadataCustomizer(b -> b.claim("mtls_endpoint_aliases", mtlsAliases(listenerProps))))
              .tokenEndpoint(te -> te
                  .accessTokenRequestConverters(list -> {
                      list.removeIf(cv -> cv instanceof OAuth2TokenExchangeAuthenticationConverter);                       // built-in converter out (spike 2)
                      list.add(0, new ExchangeAuthenticationConverter(listeners, resolvers.stream().anyMatch(r -> r.kind() == ResolvedSubject.Kind.PAT)));
                  })
                  .authenticationProviders(list -> {
                      list.removeIf(pv -> pv instanceof OAuth2TokenExchangeAuthenticationProvider);                         // built-in provider out
                      @SuppressWarnings("unchecked")
                      OAuth2TokenGenerator<?> generator = http.getSharedObject(OAuth2TokenGenerator.class);                 // the framework's own generator
                      list.add(new ExchangeAuthenticationProvider(generator, resolvers, exchangePolicy, exchangeProps.internalTtlSeconds(), clock));
                      for (int i = 0; i < list.size(); i++) {
                          if (list.get(i) instanceof OAuth2ClientCredentialsAuthenticationProvider cc) list.set(i, new InternalClientCredentialsValidator(cc, exchangeProps, listeners));   // T057
                      }
                  }))
              .authorizationEndpoint(ae -> ae.authenticationProviders(providers -> {
                  for (int i = 0; i < providers.size(); i++) {
                      if (providers.get(i) instanceof OAuth2AuthorizationCodeRequestAuthenticationProvider p) {
                          providers.set(i, new ScopeNarrowingAuthenticationProvider(p, users, clients));   // T037
                      }
                  }
              }))
              .tokenRevocationEndpoint(re -> re.revocationResponseHandler((request, response, authentication) -> {       // RFC 7009: always 200; the audit event names the client only
                  String client = authentication.getPrincipal() instanceof org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken c && c.getRegisteredClient() != null ? c.getRegisteredClient().getClientId() : "-";
                  com.shashank.unifiedauth.authserver.audit.AuthServerEvents.tokenRevoked(client);
                  response.setStatus(jakarta.servlet.http.HttpServletResponse.SC_OK);
              }))
              .tokenIntrospectionEndpoint(ie -> ie.authenticationProviders(providers -> {
                  for (int i = 0; i < providers.size(); i++) {
                      if (providers.get(i) instanceof OAuth2TokenIntrospectionAuthenticationProvider p) {
                          providers.set(i, new IntrospectionClientPolicy(new PatIntrospectionProvider(patService, new com.shashank.unifiedauth.authserver.exchange.ExternalIntrospectionAugmenter(p, oauthResolver)), Set.copyOf(props.introspection().allowedClients()), listeners::onPrivateListener));      // T042, FR-055
                      }
                  }
              }))
              .clientAuthentication(ca -> ca
                  .authenticationConverters(list -> list.add(0, new PublicClientRevocationConverter(settings.getTokenRevocationEndpoint())))
                  .authenticationProviders(list -> list.add(0, new PublicClientRevocationProvider(clients))));      // T043
        });
        http.authorizeHttpRequests(a -> a.anyRequest().authenticated())
            .cors(c -> c.configurationSource(cors))
            .exceptionHandling(e -> e.defaultAuthenticationEntryPointFor(new LoginEntryPoint(federationRegistrationIds), browserRequests()))
            .oauth2ResourceServer(rs -> rs.jwt(Customizer.withDefaults()));      // UserInfo accepts the access token as a bearer credential
        return http.build();
    }
}
