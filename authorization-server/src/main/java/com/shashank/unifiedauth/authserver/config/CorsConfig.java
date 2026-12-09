package com.shashank.unifiedauth.authserver.config;

import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

/**
 * Exact-origin CORS for the browser applications, only on the endpoints a SPA calls: discovery, keys, token,
 * revocation, and userinfo (T032, G-29). Everything else has no CORS configuration, so browsers refuse cross-origin use.
 */
@Configuration
public class CorsConfig {

    static final List<String> PATHS = List.of("/.well-known/**", "/oauth2/jwks", "/oauth2/token", "/oauth2/revoke", "/userinfo");

    @Bean
    CorsConfigurationSource corsConfigurationSource(UagpProperties props) {
        CorsConfiguration c = new CorsConfiguration();
        c.setAllowedOrigins(props.cors().allowedOrigins());       // exact origins, never "*"
        c.setAllowedMethods(List.of("GET", "POST", "OPTIONS"));
        c.setAllowedHeaders(List.of("Authorization", "Content-Type"));
        c.setAllowCredentials(false);
        c.setMaxAge(3600L);
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        PATHS.forEach(p -> source.registerCorsConfiguration(p, c));
        return source;
    }
}
