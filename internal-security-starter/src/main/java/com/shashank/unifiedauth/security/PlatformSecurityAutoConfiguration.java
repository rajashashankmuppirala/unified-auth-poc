package com.shashank.unifiedauth.security;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Import;

/**
 * Entry point of the downstream security starter. Properties are validated at start; a missing role or security value stops the application.
 * The starter has no signing, issuing, PAT, login or Authorization Server dependency (FR-032).
 */
@AutoConfiguration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@EnableConfigurationProperties(PlatformSecurityProperties.class)
@Import(PlatformSecurityConfig.class)
public class PlatformSecurityAutoConfiguration {
}
