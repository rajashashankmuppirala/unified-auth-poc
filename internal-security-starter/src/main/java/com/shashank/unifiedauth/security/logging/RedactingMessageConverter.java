package com.shashank.unifiedauth.security.logging;

import ch.qos.logback.classic.pattern.MessageConverter;
import ch.qos.logback.classic.spi.ILoggingEvent;
import java.util.regex.Pattern;

/**
 * Defence in depth for the logs (T170, SEC-006): wherever a log pattern prints the message ({@code %m}, {@code %msg}), anything shaped like a credential is replaced first: a JWT, a PAT, a
 * bearer value, an authorization code or a secret passed as a parameter. The application code does not log credentials; this makes sure a mistake, a library message or an exception text
 * cannot either. Installed by the logback-spring.xml of the Gateway and the Authorization Server.
 */
public class RedactingMessageConverter extends MessageConverter {

    private static final Pattern CREDENTIALS = Pattern.compile(
            "eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}(?:\\.[A-Za-z0-9_-]*)?"                                         // JWT (access, ID, internal, upstream)
            + "|pat_[0-9a-f]{16}_[A-Za-z0-9_-]{20,}"                                                                  // personal access token
            + "|(?i:bearer)\\s+[A-Za-z0-9._~+/=-]{8,}"                                                                // Authorization header value
            + "|(?i:(?<![A-Za-z0-9_])(?:code|id_token_hint|access_token|refresh_token|client_secret|password|token)=)[^&\\s;,)}\"']{6,}"   // query/form parameters that carry a secret
    );

    public static String redact(String message) {
        if (message == null || message.isEmpty()) return message;
        return CREDENTIALS.matcher(message).replaceAll(m -> {
            String hit = m.group();
            int eq = hit.indexOf('=');
            return eq > 0 && hit.length() > eq + 1 && !hit.startsWith("eyJ") ? java.util.regex.Matcher.quoteReplacement(hit.substring(0, eq + 1) + "[redacted]") : "[redacted]";
        });
    }

    @Override
    public String convert(ILoggingEvent event) { return redact(super.convert(event)); }
}
