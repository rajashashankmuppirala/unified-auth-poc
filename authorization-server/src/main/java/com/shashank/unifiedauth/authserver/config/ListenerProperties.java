package com.shashank.unifiedauth.authserver.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * The private listener (plan §Listeners). It serves exchange, internal client credentials, introspection and the identity API,
 * and requires a client certificate from the workload CA only. The public port never asks for a certificate.
 * Store paths must be absolute: Tomcat resolves relative paths against its own base directory (spike 1).
 */
@ConfigurationProperties("uagp.listeners")
public record ListenerProperties(@DefaultValue("9443") int privatePort, @DefaultValue("false") boolean privateEnabled,
                                 String privateKeystore, String privateTruststore, String password, @DefaultValue("auth-private") String privateKeyAlias,
                                 @DefaultValue("auth.uagp.internal") String privateHost, String privateBindHost) { }
