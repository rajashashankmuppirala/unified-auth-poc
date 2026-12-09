package com.shashank.unifiedauth.projects;

import com.shashank.unifiedauth.security.CorrelationIdFilter;
import com.shashank.unifiedauth.security.CurrentPrincipal;
import com.shashank.unifiedauth.security.PlatformPrincipal;
import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Shows what the service established from the validated token, never the token or the full claim set (T067, FR-066). */
@RestController
@RequestMapping("/api/demo")
public class DemoContextController {

    @GetMapping("/context")
    @PreAuthorize("hasAuthority('SCOPE_project:read')")
    public Map<String, Object> context(HttpServletRequest request) {
        PlatformPrincipal p = CurrentPrincipal.require();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("requestId", request.getAttribute(CorrelationIdFilter.MDC_KEY));
        m.put("mechanism", p.authMethod());
        m.put("principalId", p.id());
        m.put("principalType", p.isUser() ? "user" : "machine");
        m.put("scopes", List.copyOf(new java.util.TreeSet<>(p.scopes())));
        m.put("audience", p.audience());
        m.put("actor", p.actor());
        m.put("certificateBound", p.certificateBound());
        return m;
    }
}
