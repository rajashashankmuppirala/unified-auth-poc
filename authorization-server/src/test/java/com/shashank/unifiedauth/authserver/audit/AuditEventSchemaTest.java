package com.shashank.unifiedauth.authserver.audit;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

/** T169: every event type the server emits has an emitter, follows one schema, and cannot carry a secret. */
class AuditEventSchemaTest {

    static final Pattern LINE = Pattern.compile("^event=([a-z_]+) outcome=(\\S+) service=authorization-server requestId=(\\S+) principal=(\\S+) detail=(.*)$");
    static final Pattern SECRETISH = Pattern.compile("eyJ[A-Za-z0-9_-]{8,}\\.|pat_[0-9a-f]{16}_|(?i)bearer\\s|client_secret|password");

    ListAppender<ILoggingEvent> appender;
    Logger logger;

    @BeforeEach
    void attach() {
        logger = (Logger) LoggerFactory.getLogger("security.events");
        appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
    }

    @AfterEach
    void detach() { logger.detachAppender(appender); }

    private List<String> emitEverything() {
        AuthServerEvents.signIn("success", "usr_1", "local");
        AuthServerEvents.signIn("failure", "-", "federated");
        AuthServerEvents.userStatus("disabled", "usr_4", "usr_2");
        AuthServerEvents.userRoles("usr_4", "usr_2", "USER,VIEWER");
        AuthServerEvents.patCreated("usr_1", "patid_abc", 2);
        AuthServerEvents.patRevoked("usr_1", "patid_abc", "owner");
        AuthServerEvents.patValidation("active");
        AuthServerEvents.tokenRevoked("spa-app-a");
        AuthServerEvents.federatedAccountCreated("usr_9", "upstream");
        AuthServerEvents.exchange("issued", "api-gateway", "user", "service-a", "oauth", 12);
        AuthServerEvents.delegation("issued", "service-a", "usr_1", "service-b", 9);
        AuthServerEvents.machineToken("service-a", "service-b");
        return appender.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
    }

    @Test
    void everyEventTypeHasAnEmitterAndOneSchema() {
        List<String> lines = emitEverything();
        var types = new java.util.HashSet<String>();
        for (String line : lines) {
            var m = LINE.matcher(line);
            assertThat(m.matches()).as(line).isTrue();
            types.add(m.group(1));
        }
        assertThat(types).as("each documented type was emitted").containsExactlyInAnyOrderElementsOf(AuthServerEvents.TYPES);
    }

    @Test
    void noEventCanCarryASecretNotEvenIfACallerTriesToPassOne() {
        List<String> lines = emitEverything();
        for (String l : lines) assertThat(SECRETISH.matcher(l).find()).as(l).isFalse();
        appender.list.clear();
        AuthServerEvents.patCreated("usr_1", "pat_0123456789abcdef_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", 1);
        AuthServerEvents.exchange("refused", "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig", "user", "Bearer abc.def.ghi", "oauth", 1);
        for (var e : appender.list) assertThat(SECRETISH.matcher(e.getFormattedMessage()).find()).as(e.getFormattedMessage()).isFalse();
        assertThat(appender.list.get(0).getFormattedMessage()).contains("[redacted]");
    }

    @Test
    void fieldValuesCannotBreakTheOneLineFormat() {
        AuthServerEvents.userStatus("disabled", "a\nevent=forged outcome=x", "b\"c");
        assertThat(appender.list).hasSize(1);
        String line = appender.list.get(0).getFormattedMessage();
        assertThat(line).doesNotContain("\n").matches(LINE);
        assertThat(line.split("event=", -1)).as("a newline cannot start a second, forged event").hasSize(2);
    }
}
