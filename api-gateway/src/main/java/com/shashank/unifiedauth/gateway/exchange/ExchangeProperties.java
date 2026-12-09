package com.shashank.unifiedauth.gateway.exchange;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** The Gateway's own client identity and where its private-listener calls go (token exchange and PAT introspection). */
@ConfigurationProperties("uagp.exchange")
public record ExchangeProperties(String clientId, String tokenUri, String introspectionUri, String clientSecret) { }
