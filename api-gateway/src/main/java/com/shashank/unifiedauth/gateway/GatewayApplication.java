package com.shashank.unifiedauth.gateway;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class GatewayApplication {
    public static void main(String[] args) {
        // The JDK's java.security file sets negative DNS caching to 10 s, and that security property beats the sun.net.* system properties. A failed lookup while a
        // dependency is restarting would therefore be remembered for 10 s. Set before the first lookup (outage test, AC-045).
        java.security.Security.setProperty("networkaddress.cache.ttl", "5");
        java.security.Security.setProperty("networkaddress.cache.negative.ttl", "0");
        SpringApplication.run(GatewayApplication.class, args);
    }
}
