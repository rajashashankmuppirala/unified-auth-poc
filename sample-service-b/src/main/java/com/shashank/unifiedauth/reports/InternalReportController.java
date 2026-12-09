package com.shashank.unifiedauth.reports;

import com.shashank.unifiedauth.security.CurrentPrincipal;
import com.shashank.unifiedauth.security.PlatformPrincipal;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Machine-only operations (T141, FR-039, UC-19). Service B decides for itself: the scope {@code report:system} AND a machine principal whose identity is
 * {@code service-a}. A user, however privileged, is refused here; there is no Gateway route to this path at all.
 */
@RestController
@RequestMapping("/api/internal/reports")
public class InternalReportController {

    private final ReportRepository repo;
    private final ReportAccessPolicy policy;

    public InternalReportController(ReportRepository repo, ReportAccessPolicy policy) { this.repo = repo; this.policy = policy; }

    @PostMapping("/rebuild")
    @PreAuthorize("hasAuthority('SCOPE_report:system')")
    public Map<String, Object> rebuild() {
        PlatformPrincipal p = CurrentPrincipal.require();
        if (!policy.mayRebuild(p)) throw new ProblemException(HttpStatus.FORBIDDEN, "This operation is for the reports back-office service only.");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("rebuilt", repo.markAllRebuilt());
        out.put("performedBy", p.id());
        out.put("principalType", "machine");
        return out;
    }
}
