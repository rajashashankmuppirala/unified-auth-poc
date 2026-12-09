package com.shashank.unifiedauth.reports;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.servlet.support.SpringBootServletInitializer;

/** Deployed as service-b.war into the shared external Tomcat (FR-033). */
@SpringBootApplication
public class ReportsApplication extends SpringBootServletInitializer {

    public static void main(String[] args) {
        SpringApplication.run(ReportsApplication.class, args);
    }

    @Override
    protected SpringApplicationBuilder configure(SpringApplicationBuilder builder) {
        return builder.sources(ReportsApplication.class);
    }
}
