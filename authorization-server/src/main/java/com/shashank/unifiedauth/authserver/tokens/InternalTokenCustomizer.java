package com.shashank.unifiedauth.authserver.tokens;

import com.shashank.unifiedauth.authserver.exchange.ExchangeDecision;
import com.shashank.unifiedauth.authserver.exchange.ExchangeProperties;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;

/**
 * Internal access tokens, profiles C (user) and D (machine) in docs/architecture/token-claims.md (T056, FR-026): header {@code typ=at+jwt},
 * exactly one {@code aud}, {@code token_use=internal}. Claims come only from the validated exchange decision or the registered machine call,
 * never from request values. Not persisted (no authorization record is stored for them), so ordinary collections are fine here.
 */
public class InternalTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

    private final ExchangeProperties exchange;

    public InternalTokenCustomizer(ExchangeProperties exchange) {
        this.exchange = exchange;
    }

    @Override
    public void customize(JwtEncodingContext ctx) {
        if (!OAuth2TokenType.ACCESS_TOKEN.equals(ctx.getTokenType())) return;
        if (AuthorizationGrantType.TOKEN_EXCHANGE.equals(ctx.getAuthorizationGrantType())) exchangeToken(ctx);
        else if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(ctx.getAuthorizationGrantType()) && isWorkload(ctx)) machineToken(ctx);
    }

    static boolean isWorkload(JwtEncodingContext ctx) {
        return ctx.getRegisteredClient().getClientAuthenticationMethods().contains(ClientAuthenticationMethod.TLS_CLIENT_AUTH);
    }

    private void exchangeToken(JwtEncodingContext ctx) {
        if (!(ctx.getAuthorizationGrant() instanceof OAuth2TokenExchangeAuthenticationToken grant)
                || !(grant.getAdditionalParameters().get(ExchangeDecision.KEY) instanceof ExchangeDecision d)) {
            throw new IllegalStateException("Exchange token requested without a validated decision");
        }
        var subject = d.subject();
        ctx.getJwsHeader().type("at+jwt");
        var c = ctx.getClaims();
        c.audience(new ArrayList<>(List.of(d.audience())));
        c.expiresAt(d.expiresAt());
        c.claim("client_id", d.exchangingClientId());
        c.claim("scope", new ArrayList<>(d.scopes()));
        c.claim("token_use", "internal");
        c.claim("principal_type", subject.machine() ? "machine" : "user");
        c.claim("origin_client_id", subject.kind() == com.shashank.unifiedauth.authserver.exchange.ResolvedSubject.Kind.PAT ? "pat" : subject.originClientId());
        c.claim("source_type", subject.sourceType() != null ? subject.sourceType() : subject.kind() == com.shashank.unifiedauth.authserver.exchange.ResolvedSubject.Kind.PAT ? "pat" : "oauth");
        c.claim("source_ref", subject.sourceRef());
        c.claim("auth_method", subject.authMethod());
        Map<String, Object> act = new LinkedHashMap<>();
        act.put("sub", d.exchangingClientId());
        if (subject.priorActor() != null) act.put("act", Map.of("sub", subject.priorActor()));      // delegation: the previous actor is recorded (RFC 8693 section 4.1)
        c.claim("act", act);
        if (!subject.machine()) c.claim("roles", new ArrayList<>(subject.roles()));
    }

    private void machineToken(JwtEncodingContext ctx) {
        String client = ctx.getRegisteredClient().getClientId();
        ExchangeProperties.MachineCall call = exchange.machineCalls().stream().filter(m -> m.client().equals(client)).findFirst()
                .orElseThrow(() -> new IllegalStateException("Workload client has no machine-call entry"));
        ctx.getJwsHeader().type("at+jwt");
        var c = ctx.getClaims();
        c.audience(new ArrayList<>(List.of(call.audience())));
        c.claim("client_id", client);
        c.claim("scope", new ArrayList<>(new LinkedHashSet<>(ctx.getAuthorizedScopes())));
        c.claim("token_use", "internal");
        c.claim("principal_type", "machine");
        c.claim("origin_client_id", client);
        c.claim("source_type", "client_credentials");
        c.claim("source_ref", "cc_" + UUID.randomUUID());
        com.shashank.unifiedauth.authserver.audit.AuthServerEvents.machineToken(client, call.audience());
        c.claim("auth_method", "client_credentials");
    }
}
