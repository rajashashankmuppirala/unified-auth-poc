package com.shashank.unifiedauth.gateway.route;

import static org.springframework.cloud.gateway.server.mvc.filter.BeforeFilterFunctions.prefixPath;
import static org.springframework.cloud.gateway.server.mvc.filter.BeforeFilterFunctions.uri;
import static org.springframework.cloud.gateway.server.mvc.handler.GatewayRouterFunctions.route;
import static org.springframework.cloud.gateway.server.mvc.handler.HandlerFunctions.http;

import com.shashank.unifiedauth.gateway.audit.GatewayEvents;
import com.shashank.unifiedauth.gateway.exchange.TokenExchanger;
import com.shashank.unifiedauth.gateway.forward.ExchangeFilterFunction;
import java.util.Optional;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.web.servlet.function.RequestPredicates;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.ServerResponse;

/** One router function per route-table entry (T073). The destination origin and path prefix are fixed by configuration; the request contributes only the path. */
@Configuration
public class RouterConfig {

    @Bean
    RouterFunction<ServerResponse> gatewayRoutes(RouteTable table, TokenExchanger exchanger, GatewayEvents events) {
        Optional<RouterFunction<ServerResponse>> all = table.all().stream().map(r -> {
            var predicate = RequestPredicates.path(r.path()).and(RequestPredicates.methods(r.methods().stream().map(HttpMethod::valueOf).toArray(HttpMethod[]::new)));
            var builder = route(r.id()).route(predicate, http()).filter(ExchangeFilterFunction.forRoute(r, exchanger, events)).before(uri(table.origin(r)));
            if (!table.pathPrefix(r).isEmpty()) builder = builder.before(prefixPath(table.pathPrefix(r)));
            return builder.build();
        }).reduce(RouterFunction::and);
        return all.orElseThrow(() -> new IllegalStateException("The route table is empty"));
    }
}
