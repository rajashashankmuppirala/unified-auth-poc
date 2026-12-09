package com.shashank.unifiedauth.security;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

/** T063 */
class CorrelationAndEventTest {

    @Test
    void aValidIdentifierIsKeptAndAnythingElseIsReplaced() throws Exception {
        assertThat(CorrelationIdFilter.normalize("abcd1234-ef56")).isEqualTo("abcd1234-ef56");
        for (String bad : new String[] {"short", "has space inside", "x".repeat(65), "evil\r\nSet-Cookie: a=b", "<script>alert(1)</script>", "../../etc/passwd", "", null}) {
            String id = CorrelationIdFilter.normalize(bad);
            assertThat(id).as("input " + bad).isNotEqualTo(bad).matches("[A-Za-z0-9-]{8,64}");
        }
    }

    @Test
    void theFilterEchoesTheNormalizedIdentifier() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest(); req.addHeader("X-Request-ID", "good-request-1234");
        MockHttpServletResponse res = new MockHttpServletResponse();
        new CorrelationIdFilter().doFilter(req, res, (FilterChain) (a, b) -> { });
        assertThat(res.getHeader("X-Request-ID")).isEqualTo("good-request-1234");
        MockHttpServletRequest bad = new MockHttpServletRequest(); bad.addHeader("X-Request-ID", "bad value!");
        MockHttpServletResponse res2 = new MockHttpServletResponse();
        new CorrelationIdFilter().doFilter(bad, res2, (FilterChain) (a, b) -> { });
        assertThat(res2.getHeader("X-Request-ID")).isNotEqualTo("bad value!").matches("[A-Za-z0-9-]{8,64}");
    }

    @Test
    void eventValuesNeverCarryCredentialsOrLineBreaks() {
        String jwt = String.join(".", "eyJ" + "hbGciOiJSUzI1NiJ9", "eyJ" + "zdWIiOiJ4In0", "c2lnbmF0dXJl");   // assembled at runtime: no JWT-shaped literal in the repository
        String pat = "pat_0123456789abcdef_" + "A".repeat(43);
        assertThat(SecurityEventLogger.redact("token " + jwt + " end")).doesNotContain("eyJ").contains("[redacted]");
        assertThat(SecurityEventLogger.redact(pat)).doesNotContain("pat_0123").contains("[redacted]");
        assertThat(SecurityEventLogger.redact("Bearer abc.def.ghi")).doesNotContain("abc.def");
        assertThat(SecurityEventLogger.redact("line1\nforged event=admin\r")).doesNotContain("\n").doesNotContain("\r");
        assertThat(SecurityEventLogger.redact("x".repeat(500))).hasSizeLessThanOrEqualTo(120);
        assertThat(SecurityEventLogger.redact(null)).isEqualTo("-");
    }
}
