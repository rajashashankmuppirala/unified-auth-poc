package com.shashank.unifiedauth.reports;

import com.shashank.unifiedauth.security.CurrentPrincipal;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Administrator purge: the scope AND the role are required (T068). */
@RestController
@RequestMapping("/api/admin/reports")
public class AdminReportController {

    private final ReportRepository repo;
    private final ReportAccessPolicy policy;

    public AdminReportController(ReportRepository repo, ReportAccessPolicy policy) { this.repo = repo; this.policy = policy; }

    @PostMapping("/{id}/purge")
    @PreAuthorize("hasAuthority('SCOPE_report:admin') and hasRole('ADMIN')")
    public Map<String, Object> purge(@PathVariable String id) {
        if (!policy.administrable(CurrentPrincipal.require())) throw new ProblemException(HttpStatus.FORBIDDEN, "Administrator role required.");
        if (!repo.delete(id)) throw new ProblemException(HttpStatus.NOT_FOUND, "No such report.");
        return Map.of("purged", id);
    }
}
