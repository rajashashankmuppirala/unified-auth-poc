package com.shashank.unifiedauth.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/** T094 (FR-032, SEC-011, AC-051, AC-085): the starter can validate but never sign, issue, store PATs, log users in, or switch a validator off. */
class StarterDependencyRulesTest {

    static final Path CLASSES = Path.of("target/classes");
    static final List<String> FORBIDDEN_PACKAGES = List.of("org/springframework/security/oauth2/server/authorization", "org/springframework/security/oauth2/jwt/JwtEncoder",
            "org/springframework/security/oauth2/jwt/NimbusJwtEncoder", "com/nimbusds/jose/crypto/RSASSASigner", "com/nimbusds/jose/JWSSigner", "org/springframework/security/oauth2/client",
            "com/shashank/unifiedauth/authserver", "com/shashank/unifiedauth/gateway", "PersonalAccessToken", "formLogin", "UserDetailsService");

    private static List<Path> mainClasses() throws IOException {
        try (Stream<Path> s = Files.walk(CLASSES)) { return s.filter(p -> p.toString().endsWith(".class")).toList(); }
    }

    @Test
    void noMainClassReferencesSigningIssuingLoginOrPatTypes() throws Exception {
        for (Path p : mainClasses()) {
            String bytes = new String(Files.readAllBytes(p), StandardCharsets.ISO_8859_1);
            for (String forbidden : FORBIDDEN_PACKAGES) assertThat(bytes).as("%s must not reference %s", p.getFileName(), forbidden).doesNotContain(forbidden);
        }
    }

    @Test
    void noPropertyCanSwitchAValidatorOrTheChainOff() {
        Pattern disabling = Pattern.compile("(?i)(disable|enabled|skip|bypass|insecure|permit|ignore|trustall|noverify|verification|allowall|anonymous)");
        for (RecordComponent c : PlatformSecurityProperties.class.getRecordComponents()) {
            if (c.getName().equals("certificateBindingRequired")) continue;          // a REQUIRE flag that can only add a check (default false), documented in contracts/configuration.md
            assertThat(disabling.matcher(c.getName()).find()).as("property %s must not read like a switch", c.getName()).isFalse();
        }
        assertThat(PlatformSecurityProperties.class.getRecordComponents()).extracting(RecordComponent::getName).containsExactlyInAnyOrder("role", "sslBundle", "issuerUri", "jwkSetUri",
                "audience", "allowedCallers", "certificateBindingRequired", "clockSkew", "ownScopes", "workloads");
    }

    @Test
    void theChainAndTheCallerCheckAreNotConditionalOnAnythingButTheRole() throws Exception {
        String config = Files.readString(Path.of("src/main/java/com/shashank/unifiedauth/security/PlatformSecurityConfig.java"));
        assertThat(config).contains("havingValue = \"service\"");
        assertThat(config).doesNotContain("matchIfMissing = false").doesNotContain("enabled");
        for (Path p : Files.walk(Path.of("src/main/resources")).filter(Files::isRegularFile).toList()) {
            assertThat(Files.readString(p)).as(p.toString()).doesNotContainIgnoringCase("platform.security.enabled").doesNotContainIgnoringCase("validation.enabled");
        }
    }

    @Test
    void theRoleHasNoDefault() throws Exception {
        assertThat(Files.readString(Path.of("src/main/java/com/shashank/unifiedauth/security/PlatformSecurityProperties.java"))).doesNotContain("@DefaultValue(\"service\")");
        assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> new PlatformSecurityProperties(null, null, null, null, null, null, false, null, null, null))).isInstanceOf(IllegalArgumentException.class);
    }
}
