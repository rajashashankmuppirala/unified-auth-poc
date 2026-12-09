package com.shashank.unifiedauth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jwt.JWTClaimsSet;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;

/** T064: every defect is refused for its own reason, and every matching control is accepted. */
class InternalTokenValidationTest {

    final TestKeys keys;
    InternalTokenValidationTest() throws Exception { keys = new TestKeys(); }

    private Jwt accepted(String token) throws Exception { return keys.decoder().decode(token); }

    private void refused(String token, String category) throws Exception {
        assertThatThrownBy(() -> keys.decoder().decode(token)).isInstanceOf(JwtException.class).hasMessageContaining(category);
    }

    @Test
    void theControlTokenIsAcceptedAndExposesTheInternalProfile() throws Exception {
        Jwt jwt = accepted(keys.sign(keys.good().build()));
        assertThat(jwt.getAudience()).containsExactly("service-a");
        assertThat(jwt.<String>getClaim("token_use")).isEqualTo("internal");
    }

    @Test
    void expiredAndNotYetValid() throws Exception {
        Instant now = Instant.now();
        refused(keys.sign(keys.good().issueTime(Date.from(now.minusSeconds(400))).notBeforeTime(Date.from(now.minusSeconds(400))).expirationTime(Date.from(now.minusSeconds(200))).build()), "expired");
        accepted(keys.sign(keys.good().issueTime(Date.from(now.minusSeconds(300))).notBeforeTime(Date.from(now.minusSeconds(300))).expirationTime(Date.from(now.minusSeconds(10))).build()));                  // within the 30 s skew: control
        refused(keys.sign(keys.good().notBeforeTime(Date.from(now.plusSeconds(300))).build()), "before");
        accepted(keys.sign(keys.good().notBeforeTime(Date.from(now.plusSeconds(10))).build()));                    // within the skew: control
    }

    @Test
    void wrongIssuer() throws Exception {
        refused(keys.sign(keys.good().issuer("https://evil.example").build()), "iss");
        accepted(keys.sign(keys.good().issuer("https://auth.uagp.test:9000").build()));
    }

    @Test
    void wrongOrAmbiguousAudience() throws Exception {
        refused(keys.sign(keys.good().audience("service-b").build()), "audience");
        refused(keys.sign(keys.good().audience("gateway-api").build()), "audience");
        refused(keys.sign(keys.good().audience(List.of("service-a", "service-b")).build()), "audience");     // exactly one
        accepted(keys.sign(keys.good().audience("service-a").build()));
    }

    @Test
    void wrongOrMissingHeaderType() throws Exception {
        refused(keys.sign(keys.good().build(), "JWT"), "typ");
        refused(keys.sign(keys.good().build(), null), "typ");
        accepted(keys.sign(keys.good().build(), "at+jwt"));
    }

    @Test
    void missingOrWrongClassification() throws Exception {
        refused(keys.sign(keys.good().claim("token_use", "external").build()), "token_use");
        refused(keys.sign(keys.good().claim("token_use", null).build()), "token_use");
        accepted(keys.sign(keys.good().claim("token_use", "internal").build()));
    }

    @Test
    void unknownCallerAndMissingRequiredClaims() throws Exception {
        refused(keys.sign(keys.good().claim("client_id", "intruder").build()), "client_id");
        refused(keys.sign(keys.good().claim("client_id", "service-b").build()), "client_id");
        for (String claim : new String[] {"principal_type", "origin_client_id", "source_type", "auth_method", "scope"}) {
            refused(keys.sign(keys.good().claim(claim, null).build()), "claim_" + claim);
        }
        accepted(keys.sign(keys.good().claim("client_id", "api-gateway").build()));
    }

    @Test
    void anUnapprovedAlgorithmIsRefusedIncludingNoneAndKeyConfusion() throws Exception {
        assertThatThrownBy(() -> keys.decoder().decode(keys.unsigned(keys.good().build()))).isInstanceOf(JwtException.class);
        assertThatThrownBy(() -> keys.decoder().decode(keys.confused(keys.good().build()))).isInstanceOf(JwtException.class);
    }

    @Test
    void aTamperedSignatureOrPayloadIsRefused() throws Exception {
        String token = keys.sign(keys.good().build());
        String[] parts = token.split("\\.");
        String flippedSig = parts[2].substring(0, parts[2].length() - 3) + (parts[2].endsWith("AAA") ? "BBB" : "AAA");
        assertThatThrownBy(() -> keys.decoder().decode(parts[0] + "." + parts[1] + "." + flippedSig)).isInstanceOf(JwtException.class);
        String otherPayload = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(keys.good().subject("usr_attacker").build().toString().getBytes());
        assertThatThrownBy(() -> keys.decoder().decode(parts[0] + "." + otherPayload + "." + parts[2])).isInstanceOf(JwtException.class);
    }

    @Test
    void aTokenSignedByAnotherKeyIsRefused() throws Exception {
        TestKeys other = new TestKeys();
        assertThatThrownBy(() -> keys.decoder().decode(other.sign(other.good().build()))).isInstanceOf(JwtException.class);
    }

    @Test
    void errorMessagesNameTheCheckAndNeverTheClaimValue() throws Exception {
        assertThatThrownBy(() -> keys.decoder().decode(keys.sign(keys.good().claim("client_id", "super-secret-caller-name").build())))
                .hasMessageNotContaining("super-secret-caller-name");
    }
}
