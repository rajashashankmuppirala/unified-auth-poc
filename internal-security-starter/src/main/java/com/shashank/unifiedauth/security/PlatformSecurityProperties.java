package com.shashank.unifiedauth.security;

import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Typed, immutable {@code platform.security.*} configuration (T059, contracts/configuration.md). A missing security value stops the
 * application. There is deliberately NO property that disables a validator or the chain (SEC-011, ADR-0016).
 *
 * @param role mandatory: {@code service} (registers the resource-server chain, cannot be turned off), {@code authorization-server}
 *             (exposes the same validators for the identity-API chain, registers no chain), or {@code gateway} (observability only)
 */
@ConfigurationProperties("platform.security")
public record PlatformSecurityProperties(Role role, String issuerUri, String jwkSetUri, String audience, List<String> allowedCallers,
                                         @DefaultValue("30s") Duration clockSkew, List<String> ownScopes, String defaultCaller, List<CallerRoute> callerRoutes) {

    public record CallerRoute(String path, String caller) { }

    public enum Role {
        SERVICE, AUTHORIZATION_SERVER, GATEWAY;

        static Role parse(String v) {
            return switch (v.toLowerCase()) {
                case "service" -> SERVICE;
                case "authorization-server" -> AUTHORIZATION_SERVER;
                case "gateway" -> GATEWAY;
                default -> throw new IllegalArgumentException("platform.security.role must be service, authorization-server, or gateway");
            };
        }
    }

    public static final Duration MAX_SKEW = Duration.ofSeconds(30);

    public PlatformSecurityProperties {
        if (role == null) throw new IllegalArgumentException("platform.security.role is required (service, authorization-server, or gateway)");
        allowedCallers = allowedCallers == null ? List.of() : List.copyOf(allowedCallers);
        ownScopes = ownScopes == null ? List.of() : List.copyOf(ownScopes);
        if (clockSkew == null || clockSkew.isNegative() || clockSkew.compareTo(MAX_SKEW) > 0) throw new IllegalArgumentException("platform.security.clock-skew must be between 0 and 30s");
        callerRoutes = callerRoutes == null ? List.of() : List.copyOf(callerRoutes);
        if (defaultCaller != null && !allowedCallers.contains(defaultCaller)) {
            throw new IllegalArgumentException("platform.security.default-caller must be an allowed caller");
        }
        if (!callerRoutes.isEmpty() && (role != Role.SERVICE || defaultCaller == null)) {
            throw new IllegalArgumentException("platform.security.caller-routes requires a service with a default caller");
        }
        for (CallerRoute route : callerRoutes) {
            if (route.path() == null || !route.path().startsWith("/") || route.caller() == null || !allowedCallers.contains(route.caller())) {
                throw new IllegalArgumentException("Each caller route requires an absolute path and an allowed caller");
            }
        }
        if (role != Role.GATEWAY) {
            require(issuerUri, "issuer-uri");
            require(jwkSetUri, "jwk-set-uri");
            require(audience, "audience");
            if (allowedCallers.isEmpty()) throw new IllegalArgumentException("platform.security.allowed-callers must list at least one caller");
            if (role == Role.SERVICE && ownScopes.isEmpty()) throw new IllegalArgumentException("platform.security.own-scopes is required for a service");
        }
    }

    private static void require(String value, String name) {
        if (value == null || value.isBlank()) throw new IllegalArgumentException("platform.security." + name + " is required");
    }

    /** accepts the kebab-case role names used in configuration files */
    public static Role roleFrom(String text) { return Role.parse(text); }
}
