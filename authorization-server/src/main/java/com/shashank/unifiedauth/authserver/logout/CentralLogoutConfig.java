package com.shashank.unifiedauth.authserver.logout;

import com.shashank.unifiedauth.authserver.config.UagpProperties;
import java.io.IOException;
import java.net.URI;
import java.util.HashSet;
import java.util.Set;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * Central logout (T123, FR-044, FR-062, G-06). The protocol endpoint is the framework's OIDC end-session endpoint (advertised as {@code end_session_endpoint}
 * in discovery); this configuration supplies the response handler that also ends a federated sign-in at the upstream provider, and the return point that
 * forwards the browser on once the upstream session has ended.
 */
@Configuration
public class CentralLogoutConfig {

    @Bean
    FederatedLogoutHandler federatedLogoutHandler(UagpProperties props) {
        String upstream = props.federation() == null || props.federation().providers() == null ? "" : props.federation().providers().values().stream()
                .map(UagpProperties.Provider::endSessionUri).filter(u -> u != null && !u.isBlank()).findFirst().orElse("");
        return new FederatedLogoutHandler(upstream, props.issuer());
    }

    /**
     * Where the upstream provider returns after ending its session. It forwards ONLY to a post-logout redirect URI that is exactly registered for one of our
     * clients, so it can never be used as an open redirect.
     */
    @Controller
    static class LogoutCompleteController {
        private final Set<String> registered = new HashSet<>();

        LogoutCompleteController(UagpProperties props) {
            props.clients().values().forEach(c -> registered.addAll(c.postLogoutRedirectUris()));
        }

        @GetMapping("/logout/complete")
        void complete(@RequestParam(name = "next", required = false) String next, @RequestParam(name = "state", required = false) String state,
                      HttpServletRequest request, HttpServletResponse response) throws IOException {
            if (next != null && registered.contains(next) && URI.create(next).getRawQuery() == null) {
                response.sendRedirect(FederatedLogoutHandler.finalTarget(next, state));
            } else {
                response.sendRedirect("/login?logout");
            }
        }
    }
}
