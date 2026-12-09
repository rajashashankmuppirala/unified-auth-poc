package com.shashank.unifiedauth.gateway.security.bff;

import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Optional Backend-for-Frontend mode (FR-040 to FR-043). Off by default; when off none of its beans, routes or chains exist. The client secret comes from the
 * environment (never from a file in the repository) and is used only server-side.
 */
@ConfigurationProperties("uagp.bff")
public record BffProperties(@DefaultValue("false") boolean enabled, @DefaultValue("bff.uagp.test") String host, @DefaultValue("uagp") String registrationId,
                            @DefaultValue("gateway-bff") String clientId, @DefaultValue("") String clientSecret, String authorizationUri, String tokenUri, String jwkSetUri,
                            String revocationUri, String endSessionUri, @DefaultValue("https://auth.uagp.test:9000") String issuer,
                            @DefaultValue("https://bff.uagp.test:8443") String publicBase,
                            @DefaultValue({"openid", "profile", "project:read", "project:write", "project:admin", "report:read", "report:generate", "pat:manage"}) List<String> scopes,
                            @DefaultValue("8h") Duration absoluteTimeout, @DefaultValue("") String sslBundle) {
}
