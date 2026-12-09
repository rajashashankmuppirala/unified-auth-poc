package com.shashank.unifiedauth.projects;

import com.shashank.unifiedauth.security.CurrentPrincipal;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Administrator operations: the scope AND the role are required (T067). */
@RestController
@RequestMapping("/api/admin/projects")
public class AdminProjectController {

    private final ProjectRepository repo;
    private final ProjectAccessPolicy policy;

    private final com.shashank.unifiedauth.projects.machine.MachineClient machine;

    public AdminProjectController(ProjectRepository repo, ProjectAccessPolicy policy, com.shashank.unifiedauth.projects.machine.MachineClient machine) { this.repo = repo; this.policy = policy; this.machine = machine; }

    /**
     * A background operation Service A performs as ITSELF (T140, UC-19). An administrator may trigger it; the call to Service B carries no user: only the
     * machine identity service-a with report:system.
     */
    @PostMapping("/rebuild-reports")
    @PreAuthorize("hasAuthority('SCOPE_project:admin') and hasRole('ADMIN')")
    public java.util.Map<String, Object> rebuildReports() {
        if (!policy.administrable(com.shashank.unifiedauth.security.CurrentPrincipal.require())) throw new ProblemException(HttpStatus.FORBIDDEN, "Administrator role required.");
        return machine.rebuildReports();
    }

    @PostMapping("/{id}/archive")
    @PreAuthorize("hasAuthority('SCOPE_project:admin') and hasRole('ADMIN')")
    public Project archive(@PathVariable String id) {
        if (!policy.administrable(CurrentPrincipal.require())) throw new ProblemException(HttpStatus.FORBIDDEN, "Administrator role required.");
        Project project = repo.findById(id).orElseThrow(() -> new ProblemException(HttpStatus.NOT_FOUND, "No such project."));
        if (!repo.archive(id)) throw new ProblemException(HttpStatus.CONFLICT, "The project is already archived.");
        return repo.findById(project.id()).orElseThrow();
    }
}
