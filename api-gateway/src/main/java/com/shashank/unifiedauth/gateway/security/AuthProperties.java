package com.shashank.unifiedauth.gateway.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Where the Gateway gets the Authorization Server's public keys for EXTERNAL tokens. Fetched over a bundle that trusts the server CA only. */
@ConfigurationProperties("uagp.auth")
public record AuthProperties(String issuerUri, String jwkSetUri, String sslBundle) { }
