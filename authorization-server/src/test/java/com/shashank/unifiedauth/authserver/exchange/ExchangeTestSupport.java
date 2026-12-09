package com.shashank.unifiedauth.authserver.exchange;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;

/** Test helpers: the REAL exchange configuration from application.yaml, and subject fixtures. */
final class ExchangeTestSupport {
    private ExchangeTestSupport() { }

    static ExchangeProperties props() throws Exception {
        PropertySource<?> ps = new YamlPropertySourceLoader().load("application", new ClassPathResource("application.yaml")).get(0);
        return new Binder(ConfigurationPropertySources.from(ps)).bind("uagp.exchange", Bindable.of(ExchangeProperties.class)).get();
    }

    static ResolvedSubject user(String id, String authMethod, Set<String> scopes, List<String> roles, Instant exp) {
        return new ResolvedSubject(ResolvedSubject.Kind.OAUTH, id, false, "spa-app-a", "auth-1", authMethod, scopes, roles, exp);
    }

    static ResolvedSubject machine(Set<String> scopes, Instant exp) {
        return new ResolvedSubject(ResolvedSubject.Kind.OAUTH, "external-automation-client", true, "external-automation-client", "auth-2", "client_credentials", scopes, List.of(), exp);
    }

    static ResolvedSubject pat(String id, Set<String> scopes, Instant exp) {
        return new ResolvedSubject(ResolvedSubject.Kind.PAT, id, false, "pat", "patid_1", "pat", scopes, List.of("USER"), exp);
    }
}
