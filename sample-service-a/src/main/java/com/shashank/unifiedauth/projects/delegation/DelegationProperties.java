package com.shashank.unifiedauth.projects.delegation;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** Where Service A reaches the Authorization Server's private listener and Service B, and with which identity (T137, T138). Nothing here is a secret. */
@ConfigurationProperties("uagp.delegation")
public record DelegationProperties(String clientId, String clientSecret, String tokenUri, String serviceBUri,
                                   @DefaultValue("2s") Duration connectTimeout, @DefaultValue("5s") Duration readTimeout) {
}
