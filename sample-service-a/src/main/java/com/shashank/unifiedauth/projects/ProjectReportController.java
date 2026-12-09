package com.shashank.unifiedauth.projects;

import com.shashank.unifiedauth.projects.delegation.DelegationClient;
import com.shashank.unifiedauth.security.CurrentPrincipal;
import com.shashank.unifiedauth.security.PlatformPrincipal;
import java.util.List;
import java.util.Map;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Reports of a project, obtained from Service B ON BEHALF OF the signed-in user (T139, FR-029, UC-18). Service A holds only project scopes as its own authority
 * (FR-067): a report scope in the incoming token is merely input to the delegation, so it is checked here as a precondition and is never what authorizes the
 * operation at Service A. Service B receives a NEW token for the same person with Service A as the actor, and applies its own rules.
 */
@RestController
@RequestMapping("/api/projects/{id}")
public class ProjectReportController {

    private final ProjectRepository repo;
    private final ProjectAccessPolicy policy;
    private final DelegationClient delegation;

    public ProjectReportController(ProjectRepository repo, ProjectAccessPolicy policy, DelegationClient delegation) {
        this.repo = repo;
        this.policy = policy;
        this.delegation = delegation;
    }

    @GetMapping("/reports")
    @PreAuthorize("hasAuthority('SCOPE_project:read')")
    public List<Map<String, Object>> reports(@PathVariable String id) {
        PlatformPrincipal p = CurrentPrincipal.require();
        visibleProject(p, id);
        requireDelegable(p, "report:read");
        String token = delegation.delegatedToken("report:read");
        return delegation.callServiceB(token, HttpMethod.GET, "/api/internal/delegation/reports?projectId=" + id, null, new ParameterizedTypeReference<List<Map<String, Object>>>() { });
    }

    @PostMapping("/generate-report")
    @PreAuthorize("hasAuthority('SCOPE_project:write')")
    public ResponseEntity<Map<String, Object>> generate(@PathVariable String id) {
        PlatformPrincipal p = CurrentPrincipal.require();
        Project project = visibleProject(p, id);
        requireDelegable(p, "report:generate");
        String token = delegation.delegatedToken("report:generate");
        Map<String, Object> created = delegation.callServiceB(token, HttpMethod.POST, "/api/internal/delegation/reports/generate",
                Map.of("projectId", project.id(), "title", "Report for " + project.name()), new ParameterizedTypeReference<Map<String, Object>>() { });
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    private Project visibleProject(PlatformPrincipal p, String id) {
        if (!p.isUser()) throw new ProblemException(HttpStatus.FORBIDDEN, "Only users can request project reports.");
        return repo.findById(id).filter(x -> policy.visible(p, x)).orElseThrow(() -> new ProblemException(HttpStatus.NOT_FOUND, "No such project."));
    }

    /** the incoming token must itself hold what is to be delegated (the Authorization Server enforces this independently) */
    private static void requireDelegable(PlatformPrincipal p, String scope) {
        if (!p.hasScope(scope)) throw new ProblemException(HttpStatus.FORBIDDEN, "This sign-in does not include the permission to do this for you.");
    }
}
