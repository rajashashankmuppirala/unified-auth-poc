package com.shashank.unifiedauth.authserver.exchange;

import com.shashank.unifiedauth.authserver.config.UagpProperties;
import com.shashank.unifiedauth.authserver.pat.PatSubjectResolver;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;

/**
 * Delegation subject (T136, FR-037, FR-056): an internal token this server issued to the Gateway for the caller, presented by that caller.
 * The server verifies its own signature, type, classification, single audience, lifetime and that the actor is the Gateway with no earlier delegation,
 * then judges the ORIGINAL credential again (revoked, expired, owner disabled, permissions changed) and keeps only the scopes both still hold.
 * Whether the token is addressed to the calling client is decided with the policy, which knows the caller.
 */
@Component
public class InternalSubjectResolver implements SubjectResolver {

    private final NimbusJwtDecoder decoder;
    private final OAuthSubjectResolver oauth;
    private final PatSubjectResolver pats;

    public InternalSubjectResolver(JWKSource<SecurityContext> keys, UagpProperties props, OAuthSubjectResolver oauth, PatSubjectResolver pats) {
        this.decoder = NimbusJwtDecoder.withJwkSource(keys).build();
        OAuth2TokenValidator<Jwt> validator = new DelegatingOAuth2TokenValidator<>(new JwtTimestampValidator(Duration.ZERO), new JwtIssuerValidator(props.issuer()));
        this.decoder.setJwtValidator(validator);
        this.oauth = oauth;
        this.pats = pats;
    }

    @Override
    public ResolvedSubject.Kind kind() { return ResolvedSubject.Kind.INTERNAL; }

    @Override
    @SuppressWarnings("unchecked")
    public Optional<ResolvedSubject> resolve(String subjectToken) {
        Jwt jwt;
        try { jwt = decoder.decode(subjectToken); } catch (JwtException | IllegalArgumentException e) { return Optional.empty(); }
        Object type = jwt.getHeaders().get("typ");
        if (!"at+jwt".equals(String.valueOf(type)) || !"internal".equals(jwt.getClaimAsString("token_use"))) return Optional.empty();
        List<String> aud = jwt.getAudience();
        if (aud == null || aud.size() != 1) return Optional.empty();
        if (!"user".equals(jwt.getClaimAsString("principal_type"))) return Optional.empty();           // a machine token has no human to act for
        Object act = jwt.getClaim("act");
        if (!(act instanceof Map<?, ?> m) || !(m.get("sub") instanceof String actor) || m.get("act") != null) return Optional.empty();   // one hop only
        String sourceType = jwt.getClaimAsString("source_type"), sourceRef = jwt.getClaimAsString("source_ref");
        if (sourceRef == null || sourceType == null) return Optional.empty();
        Optional<ResolvedSubject> source = switch (sourceType) {
            case "oauth" -> oauth.resolveById(sourceRef);
            case "pat" -> pats.resolveById(sourceRef);
            default -> Optional.empty();
        };
        if (source.isEmpty() || source.get().machine() || !source.get().principalId().equals(jwt.getSubject())) return Optional.empty();
        List<String> held = jwt.getClaimAsStringList("scope");
        Set<String> scopes = new java.util.LinkedHashSet<>(held == null ? List.of() : held);
        scopes.retainAll(source.get().scopes());                                                         // never more than the source holds NOW
        Instant exp = jwt.getExpiresAt();
        if (exp == null) return Optional.empty();
        Instant expiresAt = source.get().expiresAt().isBefore(exp) ? source.get().expiresAt() : exp;    // never outlives either
        ResolvedSubject s = source.get();
        return Optional.of(new ResolvedSubject(ResolvedSubject.Kind.INTERNAL, s.principalId(), false, jwt.getClaimAsString("origin_client_id"), sourceRef,
                jwt.getClaimAsString("auth_method"), scopes, new ArrayList<>(s.roles()), expiresAt, aud.get(0), actor, sourceType));
    }
}
