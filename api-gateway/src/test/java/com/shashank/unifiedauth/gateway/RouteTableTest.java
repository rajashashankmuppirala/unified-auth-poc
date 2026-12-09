package com.shashank.unifiedauth.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import com.shashank.unifiedauth.gateway.route.RouteProperties;
import com.shashank.unifiedauth.gateway.route.RouteTable;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;

/** T073: the configured routes match docs/architecture/matrices.md §Route authorization. */
class RouteTableTest {

    static RouteProperties props() throws Exception {
        PropertySource<?> ps = new YamlPropertySourceLoader().load("application", new ClassPathResource("application.yaml")).get(0);
        return new Binder(ConfigurationPropertySources.from(ps)).bind("uagp", Bindable.of(RouteProperties.class)).get();
    }

    record Row(String method, String path, String destination, String audience, List<String> scopes, List<String> principals, List<String> mechanisms) { }

    static List<Row> matrix() throws Exception {
        String text = Files.readString(Path.of("../docs/architecture/matrices.md"));
        String section = text.substring(text.indexOf("## Route authorization"), text.indexOf("- `/ui-api/**`"));
        List<Row> rows = new ArrayList<>();
        Matcher m = Pattern.compile("^\\| (`[^|]+`) \\| ([A-Z, ]+) \\| ([^|]+) \\| ([^|]+) \\| ([^|]+) \\| ([^|]+) \\| ([^|]+) \\|$", Pattern.MULTILINE).matcher(section);
        while (m.find()) {
            String dest = switch (m.group(3).trim()) { case "AS identity API" -> "identity-api"; default -> m.group(3).trim(); };
            List<String> scopes = new ArrayList<>();
            for (String s : m.group(5).replaceAll("\\(\\+[^)]*\\)", "").split("\\+")) if (!s.isBlank()) scopes.add(s.trim());
            List<String> principals = new ArrayList<>(); for (String x : m.group(6).split(",")) principals.add(x.trim().equals("U") ? "user" : "machine");
            List<String> mech = new ArrayList<>(); for (String x : m.group(7).split(",")) mech.add(x.trim().split(" ")[0]);
            for (String path : m.group(1).split(",")) for (String method : m.group(2).split(",")) rows.add(new Row(method.trim(), path.trim().replace("`", ""), dest, m.group(4).trim(), scopes, principals, mech));
        }
        return rows;
    }

    @Test
    void everyConfiguredRouteIsARowOfTheMatrixAndEveryRowHasARoute() throws Exception {
        List<Row> matrix = matrix();
        assertThat(matrix).hasSizeGreaterThan(15);
        var configured = new TreeSet<String>();
        for (RouteProperties.Route r : props().routes()) for (String method : r.methods()) configured.add(method + " " + r.path());
        var expected = new TreeSet<String>(); matrix.forEach(r -> expected.add(r.method() + " " + r.path()));
        assertThat(expected).containsAll(configured);                                     // nothing is routed that the matrix does not list
        var missing = new TreeSet<>(expected); missing.removeAll(configured);
        // the matrix lists /api/pats and /api/pats/{id} with one shared method set; the identity API contract defines fewer, and the table follows the narrower contract
        assertThat(missing).containsExactlyInAnyOrder("DELETE /api/pats", "GET /api/pats/{id}", "POST /api/pats/{id}");
    }

    @Test
    void audiencesScopesPrincipalsAndMechanismsMatchTheMatrix() throws Exception {
        List<Row> matrix = matrix();
        for (RouteProperties.Route r : props().routes()) {
            for (String method : r.methods()) {
                Row row = matrix.stream().filter(x -> x.method().equals(method) && x.path().equals(r.path())).findFirst().orElseThrow();
                assertThat(r.destination()).as(r.id()).isEqualTo(row.destination());
                assertThat(r.audience()).as(r.id()).isEqualTo(row.audience());
                assertThat(r.scopes()).as(r.id()).containsExactlyInAnyOrderElementsOf(row.scopes());
                assertThat(r.principalTypes()).as(r.id()).containsExactlyInAnyOrderElementsOf(row.principals());
                assertThat(r.mechanisms()).as(r.id()).containsExactlyInAnyOrderElementsOf(row.mechanisms());
            }
        }
    }

    @Test
    void destinationsAreFixedHostsAndNoRouteHasAWildcardOrAnInternalPath() throws Exception {
        RouteProperties p = props();
        assertThat(p.destinations()).containsOnlyKeys("service-a", "service-b", "identity-api");
        p.destinations().values().forEach(d -> assertThat(d).startsWith("https://").doesNotContain("{").doesNotContain("*"));
        assertThat(p.routes()).allSatisfy(r -> assertThat(r.path()).doesNotContain("*").doesNotStartWith("/api/internal"));
        assertThat(p.routes()).extracting(RouteProperties.Route::audience).containsOnly("service-a", "service-b", "identity-api");
    }

    @Test
    void theTableMatchesMethodAndPathOnlyAndDeniesTheRest() throws Exception {
        RouteTable t = new RouteTable(props());
        assertThat(t.match("GET", "/api/projects/prj-1")).isPresent();
        assertThat(t.match("PUT", "/api/admin/users/usr_1/roles")).isPresent();
        assertThat(t.match("GET", "/api/projects/prj-1/extra/segments")).isEmpty();
        assertThat(t.match("DELETE", "/api/projects")).isEmpty();
        assertThat(t.match("GET", "/api/internal/reports/rebuild")).isEmpty();
        assertThat(t.match("GET", "/api/admin/pats/x/../../projects")).isEmpty();
        assertThat(t.origin(t.match("GET", "/api/reports").orElseThrow())).isEqualTo("https://tomcat.uagp.internal:8443");
        assertThat(t.pathPrefix(t.match("GET", "/api/reports").orElseThrow())).isEqualTo("/service-b");
        assertThat(t.pathPrefix(t.match("GET", "/api/pats").orElseThrow())).isEmpty();
    }
}
