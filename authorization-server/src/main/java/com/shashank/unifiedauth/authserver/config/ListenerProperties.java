package com.shashank.unifiedauth.authserver.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** Configuration for the private Authorization Server connector. */
@ConfigurationProperties("uagp.listeners")
public record ListenerProperties(@DefaultValue("9101") int privatePort, @DefaultValue("false") boolean privateEnabled,
                                 String privateBindHost) { }
