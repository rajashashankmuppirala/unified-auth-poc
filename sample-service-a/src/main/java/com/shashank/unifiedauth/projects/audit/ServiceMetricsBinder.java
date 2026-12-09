package com.shashank.unifiedauth.projects.audit;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.binder.MeterBinder;
import org.springframework.stereotype.Component;

/** Connects Service A's audit events to the application's meter registry (T171). */
@Component
public class ServiceMetricsBinder implements MeterBinder {
    @Override public void bindTo(MeterRegistry registry) { ServiceAEvents.bind(registry); }
}
