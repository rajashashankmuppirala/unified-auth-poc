package com.shashank.unifiedauth.security;

import java.util.Locale;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;

/**
 * Structured security events (T063, FR-050). One line per event with a fixed set of keys. Values are sanitised and anything that looks like a
 * credential (a JWT, a PAT) is redacted, so a caller cannot get a secret into the log through a field.
 */
public class SecurityEventLogger {

    private static final Logger log = LoggerFactory.getLogger("security.events");
    private static final Pattern SECRETISH = Pattern.compile("(eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_.-]+|pat_[0-9a-f]{16}_[A-Za-z0-9_-]{20,}|(?i:bearer)\\s+\\S+)");
    private final String service;

    public SecurityEventLogger(String service) { this.service = service; }

    public static String redact(String value) {
        if (value == null) return "-";
        String v = SECRETISH.matcher(value).replaceAll("[redacted]");
        v = v.replaceAll("[\\r\\n\\t\"=]", "_");
        return v.length() > 120 ? v.substring(0, 120) : v;
    }

    public void event(String type, String outcome, String principal, String detail) {
        log.info("event={} outcome={} service={} requestId={} principal={} detail={}", redact(type).toLowerCase(Locale.ROOT), redact(outcome), service,
                redact(MDC.get(CorrelationIdFilter.MDC_KEY)), redact(principal), redact(detail));
    }
}
