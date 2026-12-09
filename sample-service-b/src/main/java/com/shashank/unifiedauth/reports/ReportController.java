package com.shashank.unifiedauth.reports;

import com.shashank.unifiedauth.security.CurrentPrincipal;
import com.shashank.unifiedauth.security.PlatformPrincipal;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Reports API (T068, contracts/reports-api.yaml). The owner is the token subject; a project id is stored by value and never trusted. */
@RestController
@RequestMapping("/api")
public class ReportController {

    public record GenerateInput(String projectId, String title) { }

    private final ReportRepository repo;
    private final ReportAccessPolicy policy;

    public ReportController(ReportRepository repo, ReportAccessPolicy policy) { this.repo = repo; this.policy = policy; }

    @GetMapping({"/reports", "/internal/delegation/reports"})
    @PreAuthorize("hasAuthority('SCOPE_report:read')")
    public List<Report> list(@org.springframework.web.bind.annotation.RequestParam(name = "projectId", required = false) String projectId) {
        PlatformPrincipal p = CurrentPrincipal.require();
        List<Report> all = p.isUser() ? repo.listVisibleToUser(p.id()) : repo.listPublished();
        return projectId == null ? all : all.stream().filter(r -> projectId.equals(r.projectId())).toList();
    }

    @GetMapping("/reports/{id}")
    @PreAuthorize("hasAuthority('SCOPE_report:read')")
    public Report get(@PathVariable String id) {
        PlatformPrincipal p = CurrentPrincipal.require();
        return repo.findById(id).filter(r -> policy.visible(p, r)).orElseThrow(() -> new ProblemException(HttpStatus.NOT_FOUND, "No such report."));
    }

    @PostMapping({"/reports/generate", "/internal/delegation/reports/generate"})
    @PreAuthorize("hasAuthority('SCOPE_report:generate')")
    public ResponseEntity<Report> generate(@RequestBody GenerateInput in) {
        PlatformPrincipal p = CurrentPrincipal.require();
        if (!p.isUser()) throw new ProblemException(HttpStatus.FORBIDDEN, "Only users can generate reports.");
        if (in.title() == null || in.title().isBlank() || in.title().strip().length() > 160) throw new ProblemException(HttpStatus.BAD_REQUEST, "title must be 1 to 160 characters.");
        if (in.projectId() != null && in.projectId().length() > 20) throw new ProblemException(HttpStatus.BAD_REQUEST, "projectId must be at most 20 characters.");
        String content = ("Report \"" + in.title().strip() + "\" generated for " + p.id()).substring(0, Math.min(4000, ("Report \"" + in.title().strip() + "\" generated for " + p.id()).length()));
        String actor = "service-a".equals(p.clientId()) ? "service-a" : null;      // recorded only when Service A acted on the user's behalf (data-model.md)
        return ResponseEntity.status(HttpStatus.CREATED).body(repo.insert(p.id(), in.projectId(), in.title().strip(), content, actor));
    }
}
