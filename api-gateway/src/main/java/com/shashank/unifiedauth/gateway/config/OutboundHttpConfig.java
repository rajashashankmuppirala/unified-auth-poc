package com.shashank.unifiedauth.gateway.config;

import java.time.Duration;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.client.ClientHttpRequestFactory;

@Configuration
@Profile("!test")
public class OutboundHttpConfig {
    @Bean
    ClientHttpRequestFactory gatewayOutboundRequestFactory() {
        return ClientHttpRequestFactoryBuilder.detect().build(
                HttpClientSettings.defaults().withTimeouts(Duration.ofSeconds(2), Duration.ofSeconds(10)));
    }
}
