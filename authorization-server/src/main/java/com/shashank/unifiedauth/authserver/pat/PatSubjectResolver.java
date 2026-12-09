package com.shashank.unifiedauth.authserver.pat;

import com.shashank.unifiedauth.authserver.exchange.ResolvedSubject;
import com.shashank.unifiedauth.authserver.exchange.SubjectResolver;
import java.util.Optional;
import org.springframework.stereotype.Component;

/** PAT subject tokens (T106): the PAT is re-validated at every exchange (active, owner enabled, current permissions), exactly as at introspection. */
@Component
public class PatSubjectResolver implements SubjectResolver {

    private final PatService pats;

    public PatSubjectResolver(PatService pats) { this.pats = pats; }

    @Override public ResolvedSubject.Kind kind() { return ResolvedSubject.Kind.PAT; }

    @Override
    public Optional<ResolvedSubject> resolve(String subjectToken) {
        return pats.validate(subjectToken).map(v -> new ResolvedSubject(ResolvedSubject.Kind.PAT, v.owner().id(), false, "pat", v.pat().id(), "pat", v.effectiveScopes(), v.roles(), v.pat().expiresAt()));
    }

    public Optional<ResolvedSubject> resolveById(String patId) {
        return pats.validateById(patId).map(v -> new ResolvedSubject(ResolvedSubject.Kind.PAT, v.owner().id(), false, "pat", v.pat().id(), "pat", v.effectiveScopes(), v.roles(), v.pat().expiresAt()));
    }
}
