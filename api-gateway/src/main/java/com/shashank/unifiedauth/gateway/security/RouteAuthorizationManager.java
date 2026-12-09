package com.shashank.unifiedauth.gateway.security;

import com.shashank.unifiedauth.gateway.principal.GatewayAuthentication;
import com.shashank.unifiedauth.gateway.principal.GatewayPrincipal;
import com.shashank.unifiedauth.gateway.route.RouteProperties;
import com.shashank.unifiedauth.gateway.route.RouteTable;
import java.util.Optional;
import java.util.function.Supplier;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

/**
 * Per-route authorization (T076, FR-018, FR-020): method and path must be in the route table, the credential mechanism and principal type must be
 * allowed for the route, and the principal must hold every required scope. No matching route means deny. The reason is recorded on the request so
 * the error handler can answer {@code insufficient_scope} without ever echoing the token.
 */
public class RouteAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    public static final String REASON_ATTRIBUTE = "uagp.denied.reason";
    public static final String ROUTE_ATTRIBUTE = "uagp.route";
    private final RouteTable table;
    private final com.shashank.unifiedauth.gateway.audit.GatewayEvents events;

    public RouteAuthorizationManager(RouteTable table, com.shashank.unifiedauth.gateway.audit.GatewayEvents events) { this.table = table; this.events = events; }

    @Override
    public AuthorizationResult authorize(Supplier<? extends Authentication> authentication, RequestAuthorizationContext context) {
        var req = context.getRequest();
        Authentication a = authentication.get();
        if (!(a instanceof GatewayAuthentication auth) || !auth.isAuthenticated()) return deny(req, "unauthenticated", "-", "-");
        Optional<RouteProperties.Route> match = table.match(req.getMethod(), req.getRequestURI().substring(req.getContextPath().length()));
        if (match.isEmpty()) return deny(req, "no_route", "-", ((GatewayAuthentication) a).gatewayPrincipal().id());
        RouteProperties.Route route = match.get();
        GatewayPrincipal p = auth.gatewayPrincipal();
        if (!route.mechanisms().contains(p.mechanism().text())) return deny(req, "mechanism", route.id(), p.id());
        if (!route.principalTypes().contains(p.type().text())) return deny(req, "principal_type", route.id(), p.id());
        for (String required : route.scopes()) if (!p.hasScope(required)) return deny(req, "insufficient_scope", route.id(), p.id());
        req.setAttribute(ROUTE_ATTRIBUTE, route);
        events.routeAuthorization("granted", route.id(), p.id(), "-");
        return new AuthorizationDecision(true);
    }

    private AuthorizationDecision deny(jakarta.servlet.http.HttpServletRequest req, String reason, String routeId, String principal) {
        req.setAttribute(REASON_ATTRIBUTE, reason);
        events.routeAuthorization("denied", routeId, principal, reason);
        return new AuthorizationDecision(false);
    }
}
