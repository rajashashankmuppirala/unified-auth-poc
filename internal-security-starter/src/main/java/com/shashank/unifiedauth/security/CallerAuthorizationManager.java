package com.shashank.unifiedauth.security;

import java.security.cert.X509Certificate;
import java.util.Map;
import java.util.function.Supplier;
import javax.security.auth.x500.X500Principal;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

/**
 * Presenter correspondence (T061, SEC-010, FR-035): the certificate on the TLS connection must be the workload the token names. The subject DN of the
 * connection certificate must equal the DN configured for {@code client_id}, and {@code act.sub}, when present, must be that same client. A token
 * is therefore useless to any other workload that obtains it. Always on: no property or profile disables this check (SEC-011).
 * With {@code certificate-binding-required} the token's {@code cnf} must also match the presented certificate.
 */
public class CallerAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    static final String CERT_ATTRIBUTE = "jakarta.servlet.request.X509Certificate";
    private final Map<String, String> workloads;
    private final boolean bindingRequired;

    public CallerAuthorizationManager(PlatformSecurityProperties props) {
        Map<String, String> normalized = new java.util.HashMap<>();
        props.workloads().forEach((client, dn) -> normalized.put(client, new X500Principal(dn).getName()));
        this.workloads = Map.copyOf(normalized);
        this.bindingRequired = props.certificateBindingRequired();
    }

    @Override
    public AuthorizationResult authorize(Supplier<? extends Authentication> authentication, RequestAuthorizationContext context) {
        Authentication a = authentication.get();
        if (!(a instanceof PlatformAuthenticationToken token) || !token.isAuthenticated()) return new AuthorizationDecision(false);
        Jwt jwt = token.getToken();
        Object attr = context.getRequest().getAttribute(CERT_ATTRIBUTE);
        if (!(attr instanceof X509Certificate[] chain) || chain.length == 0) return new AuthorizationDecision(false);
        String expectedDn = workloads.get(jwt.getClaimAsString("client_id"));
        if (expectedDn == null || !expectedDn.equals(chain[0].getSubjectX500Principal().getName())) return new AuthorizationDecision(false);
        PlatformPrincipal principal = token.platformPrincipal();
        if (principal.actor() != null && !principal.actor().equals(principal.clientId())) return new AuthorizationDecision(false);
        if (bindingRequired && !InternalTokenValidators.certificateMatches(jwt, chain[0])) return new AuthorizationDecision(false);
        return new AuthorizationDecision(true);
    }
}
