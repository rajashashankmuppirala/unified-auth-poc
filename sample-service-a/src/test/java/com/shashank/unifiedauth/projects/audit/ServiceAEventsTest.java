package com.shashank.unifiedauth.projects.audit;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

/** T169: Service A's audit events follow the shared one-line schema and cannot carry a credential. */
class ServiceAEventsTest {

    static final Pattern LINE = Pattern.compile("^event=([a-z_]+) outcome=(\\S+) service=service-a requestId=(\\S+) principal=(\\S+) detail=(.*)$");

    @Test
    void everyEventTypeFollowsTheSchemaAndRedactsCredentials() {
        Logger logger = (Logger) LoggerFactory.getLogger("security.events");
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            ServiceAEvents.delegatedCall("issued", "usr_1", "service-b");
            ServiceAEvents.machineCall("issued", "service-b");
            ServiceAEvents.serviceCall("success", "usr_1", "service-b", 200);
            ServiceAEvents.serviceCall("refused", "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig", "service-b", 403);
            var types = new java.util.HashSet<String>();
            for (var e : appender.list) {
                String line = e.getFormattedMessage();
                var m = LINE.matcher(line);
                assertThat(m.matches()).as(line).isTrue();
                types.add(m.group(1));
                assertThat(line).doesNotContain("eyJhbGci");
            }
            assertThat(types).containsExactlyInAnyOrderElementsOf(ServiceAEvents.TYPES);
            assertThat(appender.list.get(3).getFormattedMessage()).contains("[redacted]");
        } finally {
            logger.detachAppender(appender);
        }
    }
}
