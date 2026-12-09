package com.shashank.unifiedauth.gateway.config;

import java.time.Duration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.ClientHttpRequestFactory;

/**
 * Outbound TLS (T074, FR-034, FR-059, ADR-0015): the Gateway presents its {@code api-gateway} client certificate and trusts only the server CA with
 * hostname verification. Gateway MVC applies a {@link ClientHttpRequestFactory} bean to its proxy client, so Tomcat calls use this bundle.
 * Timeouts follow FR-060: 2 s connect, 10 s read for Gateway-to-service calls.
 */
@Configuration
@ConditionalOnProperty(prefix = "spring.ssl.bundle.jks.outbound.keystore", name = "location")
public class OutboundSslConfig {

    @Bean
    ClientHttpRequestFactory gatewayOutboundRequestFactory(SslBundles bundles) {
        return ClientHttpRequestFactoryBuilder.detect().build(HttpClientSettings.ofSslBundle(bundles.getBundle("outbound")).withTimeouts(Duration.ofSeconds(2), Duration.ofSeconds(10)));
    }
}
