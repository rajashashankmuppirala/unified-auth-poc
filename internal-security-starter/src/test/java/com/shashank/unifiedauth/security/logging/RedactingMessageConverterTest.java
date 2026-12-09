package com.shashank.unifiedauth.security.logging;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.LoggingEvent;
import org.junit.jupiter.api.Test;

/** T170: log lines never carry a credential, whatever shape it arrives in. */
class RedactingMessageConverterTest {

    static final String JWT = String.join(".", "ey" + "JhbGciOiJSUzI1NiIsImtpZCI6InRlc3QifQ", "ey" + "JzdWIiOiJ1c3JfMSIsImV4cCI6MTc2NDAwMDAwMH0", "c2lnbmF0dXJlLXZhbHVlLWhlcmU");      // assembled at run time: no token-shaped literal in the repository
    static final String PAT = "pa" + "t_0123456789abcdef_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrs";

    @Test
    void tokenShapesAreMaskedWhereverTheyAppear() {
        for (String in : new String[] {"token " + JWT + " rejected", "Authorization: Bearer " + JWT, "bearer abcdefghijklmnop", "PAT " + PAT + " used", "{\"access_token\":\"" + JWT + "\"}"}) {
            String out = RedactingMessageConverter.redact(in);
            assertThat(out).as(in).doesNotContain("ey" + "JhbGci").doesNotContain("0123456789abcdef_ABC").doesNotContain("abcdefghijklmnop").contains("[redacted]");
        }
    }

    @Test
    void secretsInParametersAreMaskedButTheParameterNamesStayForDiagnosis() {
        String out = RedactingMessageConverter.redact("GET /login/oauth2/code/uagp?code=AbCdEf123456_-xyz&state=abc and POST client_secret=s3cr3tvalue&grant_type=code id_token_hint=aaaa.bbbbbbbbbb.cccc");
        assertThat(out).contains("code=[redacted]").contains("client_secret=[redacted]").contains("state=abc").contains("grant_type=code").doesNotContain("AbCdEf123456").doesNotContain("s3cr3tvalue");
        assertThat(RedactingMessageConverter.redact("password=hunter22 secret")).isEqualTo("password=[redacted] secret");
    }

    @Test
    void ordinaryTextIsUntouched() {
        String plain = "event=authentication outcome=success principal=usr_00000000-0000-0000-0000-000000000001 detail=mechanism=pat";
        assertThat(RedactingMessageConverter.redact(plain)).isEqualTo(plain);
        assertThat(RedactingMessageConverter.redact("Exchanged for audience service-a (subject kind PAT)")).doesNotContain("[redacted]");
        assertThat(RedactingMessageConverter.redact("session code review passed")).doesNotContain("[redacted]");
        assertThat(RedactingMessageConverter.redact(null)).isNull();
    }

    @Test
    void theConverterAppliesToTheFormattedMessageOfAnEvent() {
        var converter = new RedactingMessageConverter();
        converter.start();
        var event = new LoggingEvent("x", new LoggerContext().getLogger("t"), Level.INFO, "callback with code={} and {}", null, new Object[] {"SuperSecretCode123456", "Bearer " + JWT});
        assertThat(converter.convert(event)).doesNotContain("SuperSecretCode123456").doesNotContain("eyJ");
    }
}
