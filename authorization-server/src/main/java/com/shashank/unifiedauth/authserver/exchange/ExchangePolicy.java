package com.shashank.unifiedauth.authserver.exchange;

import com.shashank.unifiedauth.authserver.identity.PermissionModel;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * Evaluates the exchange policy matrix (T053). The decision is a pure function of configuration and the resolved subject; nothing the
 * caller sends can widen it. Requests outside the permitted intersection are refused in full: scopes are never silently dropped.
 */
@Component
public class ExchangePolicy {

    /** PAT-grantable scopes that may be carried into an identity-api token on the PAT-creation route only (matrices §Carry-through). */
    public static final Set<String> CARRY_THROUGH = Set.of("project:read", "project:write", "project:admin", "report:read", "report:generate", "report:admin");

    public record Decision(String audience, Set<String> scopes, ExchangeProperties.Policy row) { }

    private final ExchangeProperties props;

    public ExchangePolicy(ExchangeProperties props) {
        this.props = props;
    }

    /** only a client with a delegation row is offered the chance to present an internal token as a subject (the Gateway never is) */
    public boolean mayDelegate(String clientId) {
        return props.policies().stream().anyMatch(p -> p.client().equals(clientId) && p.subjectKind().equals("internal"));
    }

    public Decision evaluate(String clientId, ResolvedSubject subject, String audience, Set<String> requested) {
        if (subject.kind() == ResolvedSubject.Kind.INTERNAL) {
            // Delegation (FR-056): the token must be addressed to the CALLER and have been obtained by the Gateway; one hop only.
            if (!clientId.equals(subject.audience())) throw ExchangeErrors.invalidTarget("Subject token is not addressed to the caller");
            if (!"api-gateway".equals(subject.priorActor())) throw ExchangeErrors.invalidTarget("Subject token was not obtained by the Gateway");
        }
        String kind = subject.kind().name().toLowerCase();
        List<ExchangeProperties.Policy> clientRows = props.policies().stream().filter(p -> p.client().equals(clientId)).toList();
        if (clientRows.isEmpty()) throw ExchangeErrors.unauthorizedClient("Client may not exchange tokens");
        Optional<ExchangeProperties.Policy> row = clientRows.stream().filter(p -> p.subjectKind().equals(kind) && p.audience().equals(audience)
                && p.principals().contains(subject.machine() ? "machine" : "user")).findFirst();
        if (row.isEmpty()) throw ExchangeErrors.invalidTarget("Target audience is not permitted for this subject");
        ExchangeProperties.Policy policy = row.get();
        if (policy.requireInteractive() && !subject.interactive()) throw ExchangeErrors.invalidTarget("Target audience requires an interactive sign-in");
        if (requested.isEmpty()) throw ExchangeErrors.invalidScope("A scope is required");
        Set<String> allowedByRow = new LinkedHashSet<>(policy.scopes());
        allowedByRow.addAll(policy.delegableScopes());
        if (!allowedByRow.containsAll(requested)) throw ExchangeErrors.invalidScope("Requested scope is not permitted for this audience");
        Set<String> subjectMay = new LinkedHashSet<>(subject.scopes());
        if (!subject.machine()) subjectMay.retainAll(PermissionModel.allHumanScopes());      // defensive: only known human scopes
        if (!subjectMay.containsAll(requested)) throw ExchangeErrors.invalidScope("Requested scope exceeds the subject's permissions");
        Set<String> issued = new LinkedHashSet<>(requested);
        if (policy.carryThrough() && requested.contains("pat:manage")) {
            for (String s : CARRY_THROUGH) if (subjectMay.contains(s)) issued.add(s);          // fixed set, server-side
        }
        return new Decision(audience, issued, policy);
    }
}
