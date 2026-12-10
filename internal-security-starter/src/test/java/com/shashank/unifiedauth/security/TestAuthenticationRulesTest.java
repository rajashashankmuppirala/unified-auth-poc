package com.shashank.unifiedauth.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * T181 (AC-060, SEC-009): a build rule. Security tests must exercise REAL authentication, and no test or script may relax certificate or hostname verification. The build fails when any module's
 * test sources or any script contains a mock-user annotation or Spring's test post-processors that fabricate an authentication, or a switch that turns certificate verification off. The rule
 * itself is proven by planted violations (a rule that cannot fail proves nothing). Browser certificate trust by public-key pinning of the project CA is the one permitted form and is checked
 * for explicitly (no blanket ignore).
 */
class TestAuthenticationRulesTest {

    /** substitutes for authentication in tests */
    static final Map<String, Pattern> SUBSTITUTES = Map.of(
            "mock user annotation", Pattern.compile("@WithMock(User|Jwt)|@WithUserDetails|@WithAnonymousUser|@WithSecurityContext"),
            "fabricated authentication post-processor", Pattern.compile("SecurityMockMvcRequestPostProcessors\\.(jwt|opaqueToken|user|authentication|testSecurityContext)\\s*\\(|\\.with\\(\\s*(jwt|opaqueToken|authentication|user)\\s*\\("),
            "authentication planted in the security context", Pattern.compile("SecurityContextHolder\\.getContext\\(\\)\\.setAuthentication|new\\s+(Jwt|PreAuthenticated|Test)AuthenticationToken"));

    /** the strictest rule applies where the whole point is real authentication: the integration and browser tests. A unit test of a client class may hand it an incoming principal. */
    static final List<String> STRICT = List.of("authentication planted in the security context");

    /** certificate or hostname verification switched off */
    static final Map<String, Pattern> RELAXATIONS = Map.of(
            "trust-all manager or hostname verifier", Pattern.compile("TrustAll|InsecureTrustManager|new\\s+X509TrustManager|ALLOW_ALL_HOSTNAME|NoopHostnameVerifier|setHostnameVerifier\\s*\\(|setEndpointIdentificationAlgorithm\\s*\\(\\s*(null|\"\")"),
            "blanket certificate-error bypass in a browser", Pattern.compile("--ignore-certificate-errors(?!-spki-list)|ignoreHTTPSErrors|setIgnoreHTTPSErrors"),
            "curl with verification off", Pattern.compile("curl[^\\n|;]*\\s(-k|--insecure)(\\s|$)"),
            "node or python verification off", Pattern.compile("rejectUnauthorized\\s*:\\s*false|NODE_TLS_REJECT_UNAUTHORIZED|verify\\s*=\\s*False"),
            "disabled tests", Pattern.compile("@Disabled\\b"));

    static List<String> violations(String name, String content) {
        List<String> found = new ArrayList<>();
        boolean integration = name.startsWith("integration-tests") || name.equals("planted");
        SUBSTITUTES.forEach((kind, p) -> { if ((integration || !STRICT.contains(kind)) && p.matcher(content).find()) found.add(name + ": " + kind); });
        RELAXATIONS.forEach((kind, p) -> { if (p.matcher(content).find()) found.add(name + ": " + kind); });
        return found;
    }

    private static Path root() {
        Path here = Path.of("").toAbsolutePath();
        return Files.exists(here.resolve("pom.xml")) && Files.exists(here.resolve("integration-tests")) ? here : here.getParent();
    }

    private static boolean scanned(Path p) {
        String s = p.toString().replace('\\', '/');
        boolean testSource = s.contains("/src/test/") && s.endsWith(".java") || s.contains("/integration-tests/src/");
        boolean script = s.contains("/scripts/") && (s.endsWith(".sh") || s.endsWith(".py"));
        return (testSource || script) && !s.contains("/target/") && !s.contains("/node_modules/") && !s.endsWith("/TestAuthenticationRulesTest.java") && !s.endsWith("/check-versions.sh");
    }

    @Test
    void theRuleFindsPlantedViolationsOfEveryKind() {
        String[] planted = {"@WithMockUser(roles = \"ADMIN\") void t() {}", "mvc.perform(get(\"/x\").with(SecurityMockMvcRequestPostProcessors.jwt()))", "SecurityContextHolder.getContext().setAuthentication(a);",
                "TrustManager t = new TrustAllCerts();", "builder.hostnameVerifier((h, s) -> true); client.setHostnameVerifier(v);", "args.add(\"--ignore-certificate-errors\")", "curl -k https://x", "curl -sS --insecure https://x",
                "{ rejectUnauthorized: false }", "requests.get(u, verify=False)", "@Disabled void skipped() {}"};
        for (String p : planted) assertThat(violations("planted", p)).as(p).isNotEmpty();
        assertThat(violations("ok", "browser args: --ignore-certificate-errors-spki-list=abc, no mock users, uses real tokens")).isEmpty();
        assertThat(violations("ok", "curl -sS --cacert ca.pem https://x")).isEmpty();
    }

    @Test
    void noTestSourceOrScriptInTheRepositorySubstitutesAuthenticationOrRelaxesVerification() throws IOException {
        Path root = root();
        List<String> all = new ArrayList<>();
        int files = 0;
        try (Stream<Path> walk = Files.walk(root)) {
            for (Path p : (Iterable<Path>) walk.filter(Files::isRegularFile).filter(TestAuthenticationRulesTest::scanned)::iterator) {
                files++;
                all.addAll(violations(root.relativize(p).toString(), Files.readString(p)));
            }
        }
        assertThat(files).as("the scan covered the repository's test sources and scripts").isGreaterThan(80);
        assertThat(all).as("violations").isEmpty();
    }

    @Test
    void browserTestsUseDockerDnsForLocalDemoHosts() throws IOException {
        Path browsers = root().resolve("integration-tests/src/test/java/com/shashank/unifiedauth/tests/browser/support/Browsers.java");
        String source = Files.readString(browsers);
        assertThat(source).contains("--host-resolver-rules=").contains("--ignore-certificate-errors-spki-list=")
                .doesNotContainPattern("--ignore-certificate-errors(?!-spki-list)");
    }
}
