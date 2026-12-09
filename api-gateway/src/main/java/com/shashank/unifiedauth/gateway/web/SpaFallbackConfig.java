package com.shashank.unifiedauth.gateway.web;

import java.nio.file.Path;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Wiring for the host-based static hosting of the two applications (T122). */
@Configuration
public class SpaFallbackConfig {

    @Bean
    SpaHostingFilter spaHostingFilter(@Value("${uagp.static.root:/app/static}") String root, @Value("${uagp.auth.issuer-uri}") String authority,
                                    @Value("${uagp.bff.enabled:false}") boolean bffEnabled) {
        return new SpaHostingFilter(Path.of(root), authority, bffEnabled);
    }

    /** the filter belongs to the static security chain only; stop Boot from also registering it as a plain servlet filter */
    @Bean
    org.springframework.boot.web.servlet.FilterRegistrationBean<SpaHostingFilter> spaHostingFilterRegistration(SpaHostingFilter filter) {
        var registration = new org.springframework.boot.web.servlet.FilterRegistrationBean<>(filter);
        registration.setEnabled(false);
        return registration;
    }
}
