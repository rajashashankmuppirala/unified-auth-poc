package com.shashank.unifiedauth.authserver.identity;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/** T030: the model reproduces every cell of the scope and role matrix in docs/architecture/matrices.md. */
class PermissionModelTest {

    static final Path MATRICES = Path.of("../docs/architecture/matrices.md");

    record Row(String scope, boolean user, boolean viewer, boolean admin, boolean machineOnly, String pat) { }

    static List<Row> rows() throws Exception {
        String text = Files.readString(MATRICES);
        String section = text.substring(text.indexOf("## Scope and role"), text.indexOf("## Client registration"));
        List<Row> rows = new ArrayList<>();
        Matcher m = Pattern.compile("^\\| `([a-z]+:[a-z]+)` \\|(.*)\\|$", Pattern.MULTILINE).matcher(section);
        while (m.find()) {
            String[] c = m.group(2).split("\\|", -1);   // USER, VIEWER, ADMIN, Machine-only, PAT allowed
            rows.add(new Row(m.group(1), c[0].contains("✓"), c[1].contains("✓"), c[2].contains("✓"), c[3].contains("✓"), c[4].trim()));
        }
        return rows;
    }

    @Test
    void theMatrixHasNineScopedRows() throws Exception {
        assertThat(rows()).extracting(Row::scope).containsExactlyInAnyOrder("project:read", "project:write", "project:admin",
                "report:read", "report:generate", "report:admin", "report:system", "pat:manage", "identity:admin");
    }

    @Test
    void everyRoleCellMatches() throws Exception {
        for (Row r : rows()) {
            assertThat(PermissionModel.scopesFor(List.of("USER")).contains(r.scope())).as("USER %s", r.scope()).isEqualTo(r.user());
            assertThat(PermissionModel.scopesFor(List.of("VIEWER")).contains(r.scope())).as("VIEWER %s", r.scope()).isEqualTo(r.viewer());
            assertThat(PermissionModel.scopesFor(List.of("ADMIN")).contains(r.scope())).as("ADMIN %s", r.scope()).isEqualTo(r.admin());
        }
    }

    @Test
    void machineOnlyAndPatColumnsMatch() throws Exception {
        for (Row r : rows()) {
            assertThat(PermissionModel.isMachineOnly(r.scope())).as("machine-only %s", r.scope()).isEqualTo(r.machineOnly());
            assertThat(PermissionModel.isPatForbidden(r.scope())).as("PAT forbidden %s", r.scope()).isEqualTo(r.pat().equals("never"));
        }
    }

    @Test
    void machineOnlyScopesAreNeverGrantedToAHumanRole() {
        assertThat(PermissionModel.allHumanScopes()).doesNotContain("report:system");
    }

    @Test
    void unknownRolesAndNoRolesGrantNothing() {
        assertThat(PermissionModel.scopesFor(List.of("SUPERUSER"))).isEmpty();
        assertThat(PermissionModel.scopesFor(List.of())).isEmpty();
    }

    @Test
    void multipleRolesUnion() {
        assertThat(PermissionModel.scopesFor(List.of("VIEWER", "USER"))).contains("project:write", "report:generate");
    }

    @Test
    void signInScopesAreNotPermissions() {
        assertThat(PermissionModel.isSignInScope("openid")).isTrue();
        assertThat(PermissionModel.allHumanScopes()).doesNotContain("openid", "profile");
    }
}
