package com.shashank.unifiedauth.gateway.route;

import java.util.List;
import java.util.Map;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The route table (T073, FR-020, matrices.md §Route authorization). Typed and immutable: it builds BOTH the router functions and the authorization
 * rules, so routing and authorization cannot drift. Destinations are fixed hosts from configuration; no part of a destination comes from a request.
 */
@ConfigurationProperties("uagp")
public record RouteProperties(Map<String, String> destinations, List<Route> routes) {

    public RouteProperties {
        destinations = destinations == null ? Map.of() : Map.copyOf(destinations);
        routes = routes == null ? List.of() : List.copyOf(routes);
        for (Route r : routes) {
            if (!destinations.containsKey(r.destination())) throw new IllegalArgumentException("Route " + r.id() + " names an unknown destination " + r.destination());
        }
    }

    /**
     * @param audience the single audience of the internal token requested for this route
     * @param scopes required scopes; the exchange asks for these plus {@code delegableScopes}
     * @param principalTypes {@code user}, {@code machine}
     * @param mechanisms {@code jwt}, {@code pat}
     */
    public record Route(String id, String path, List<String> methods, String destination, String audience, List<String> scopes, List<String> delegableScopes,
                        List<String> principalTypes, List<String> mechanisms) {
        public Route {
            methods = List.copyOf(methods);
            scopes = scopes == null ? List.of() : List.copyOf(scopes);
            delegableScopes = delegableScopes == null ? List.of() : List.copyOf(delegableScopes);
            principalTypes = List.copyOf(principalTypes);
            mechanisms = List.copyOf(mechanisms);
            if (!path.startsWith("/api/") || path.contains("*")) throw new IllegalArgumentException("Route " + id + ": paths are explicit /api/... patterns, never wildcards");
        }

        /** every scope the exchange must ask for */
        public List<String> exchangeScopes() {
            List<String> all = new java.util.ArrayList<>(scopes);
            delegableScopes.stream().filter(s -> !all.contains(s)).forEach(all::add);
            return all;
        }
    }
}
