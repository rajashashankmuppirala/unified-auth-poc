package com.shashank.unifiedauth.gateway.route;

import java.net.URI;
import java.util.List;
import java.util.Optional;
import org.springframework.http.server.PathContainer;
import org.springframework.stereotype.Component;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

/** Resolves a request to its route. Anything not in the table is denied (FR-020). */
@Component
public class RouteTable {

    private record Compiled(RouteProperties.Route route, PathPattern pattern) { }

    private final List<Compiled> routes;
    private final RouteProperties props;

    public RouteTable(RouteProperties props) {
        this.props = props;
        PathPatternParser parser = new PathPatternParser();
        this.routes = props.routes().stream().map(r -> new Compiled(r, parser.parse(r.path()))).toList();
    }

    public List<RouteProperties.Route> all() { return routes.stream().map(Compiled::route).toList(); }

    public Optional<RouteProperties.Route> match(String method, String path) {
        PathContainer container = PathContainer.parsePath(path);
        return routes.stream().filter(c -> c.route().methods().contains(method.toUpperCase()) && c.pattern().matches(container)).map(Compiled::route).findFirst();
    }

    /** scheme://host:port of the fixed destination */
    public String origin(RouteProperties.Route r) {
        URI u = URI.create(props.destinations().get(r.destination()));
        return u.getScheme() + "://" + u.getAuthority();
    }

    /** the fixed path prefix of the destination, such as /service-a (empty for none) */
    public String pathPrefix(RouteProperties.Route r) {
        String p = URI.create(props.destinations().get(r.destination())).getPath();
        return p == null || p.equals("/") ? "" : p.replaceAll("/+$", "");
    }
}
