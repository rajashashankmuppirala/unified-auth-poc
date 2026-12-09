package com.shashank.unifiedauth.authserver.exchange;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Immutable exchange policy (matrices.md §Token exchange policy, contracts/configuration.md). Anything not listed is refused.
 * {@code lifetime} is the cap for an internal token (maximum 300 s, FR-026).
 */
@ConfigurationProperties("uagp.exchange")
public record ExchangeProperties(List<Policy> policies, List<MachineCall> machineCalls, @DefaultValue("120") long internalTtlSeconds) {

    public ExchangeProperties {
        policies = policies == null ? List.of() : List.copyOf(policies);
        machineCalls = machineCalls == null ? List.of() : List.copyOf(machineCalls);
        if (internalTtlSeconds <= 0 || internalTtlSeconds > 300) throw new IllegalArgumentException("uagp.exchange.internal-ttl-seconds must be 1..300");
    }

    /** subjectKind: oauth | pat | internal. principals: which principal types the row serves (user, machine). */
    public record Policy(String client, String subjectKind, String audience, List<String> scopes, List<String> delegableScopes,
                         List<String> principals, boolean requireInteractive, boolean carryThrough) {
        public Policy {
            scopes = scopes == null ? List.of() : List.copyOf(scopes);
            delegableScopes = delegableScopes == null ? List.of() : List.copyOf(delegableScopes);
            principals = principals == null || principals.isEmpty() ? List.of("user", "machine") : List.copyOf(principals);
        }
    }

    /** Internal client_credentials (FR-064): (client, audience, scopes) on the private listener only. */
    public record MachineCall(String client, String audience, List<String> scopes) {
        public MachineCall { scopes = scopes == null ? List.of() : List.copyOf(scopes); }
    }
}
