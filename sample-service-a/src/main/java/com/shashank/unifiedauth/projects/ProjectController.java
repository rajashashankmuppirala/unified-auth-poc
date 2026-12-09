package com.shashank.unifiedauth.projects;

import com.shashank.unifiedauth.security.CurrentPrincipal;
import com.shashank.unifiedauth.security.PlatformPrincipal;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Projects API (T067, contracts/projects-api.yaml): 404 for invisible, 403 for visible but not allowed. The owner is always the token subject. */
@RestController
@RequestMapping("/api/projects")
public class ProjectController {

    /** unknown properties are rejected by the JSON mapper, so an {@code ownerId} sent by a caller is a 400, never an assignment */
    public record ProjectInput(String name, String description, String visibility) { }
    public record ProjectUpdate(String name, String description, String visibility, Long version) { }

    private final ProjectRepository repo;
    private final ProjectAccessPolicy policy;

    public ProjectController(ProjectRepository repo, ProjectAccessPolicy policy) { this.repo = repo; this.policy = policy; }

    @GetMapping
    @PreAuthorize("hasAuthority('SCOPE_project:read')")
    public List<Project> list() {
        PlatformPrincipal p = CurrentPrincipal.require();
        return p.isUser() ? repo.listVisibleToUser(p.id()) : repo.listPublished();
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAuthority('SCOPE_project:read')")
    public Project get(@PathVariable String id) {
        return visibleOr404(id);
    }

    @PostMapping
    @PreAuthorize("hasAuthority('SCOPE_project:write')")
    public ResponseEntity<Project> create(@RequestBody ProjectInput in) {
        PlatformPrincipal p = CurrentPrincipal.require();
        if (!p.isUser()) throw new ProblemException(HttpStatus.FORBIDDEN, "Only users can create projects.");
        String visibility = in.visibility() == null ? "PRIVATE" : in.visibility();
        validate(in.name(), in.description(), visibility);
        return ResponseEntity.status(HttpStatus.CREATED).body(repo.insert(p.id(), in.name().strip(), in.description(), visibility));
    }

    @PutMapping("/{id}")
    @PreAuthorize("hasAuthority('SCOPE_project:write')")
    public Project update(@PathVariable String id, @RequestBody ProjectUpdate in) {
        PlatformPrincipal p = CurrentPrincipal.require();
        Project project = visibleOr404(id);
        if (!p.isUser() || !project.ownerId().equals(p.id())) throw new ProblemException(HttpStatus.FORBIDDEN, "Only the owner can change this project.");
        if (project.archived()) throw new ProblemException(HttpStatus.CONFLICT, "The project is archived.");
        if (in.version() == null) throw new ProblemException(HttpStatus.BAD_REQUEST, "version is required.");
        String visibility = in.visibility() == null ? project.visibility() : in.visibility();
        validate(in.name(), in.description(), visibility);
        if (!repo.update(id, in.version(), in.name().strip(), in.description(), visibility)) throw new ProblemException(HttpStatus.CONFLICT, "The project was changed by someone else.");
        return repo.findById(id).orElseThrow();
    }

    private Project visibleOr404(String id) {
        PlatformPrincipal p = CurrentPrincipal.require();
        return repo.findById(id).filter(x -> policy.visible(p, x)).orElseThrow(() -> new ProblemException(HttpStatus.NOT_FOUND, "No such project."));
    }

    static void validate(String name, String description, String visibility) {
        if (name == null || name.isBlank() || name.strip().length() > 120) throw new ProblemException(HttpStatus.BAD_REQUEST, "name must be 1 to 120 characters.");
        if (description != null && description.length() > 2000) throw new ProblemException(HttpStatus.BAD_REQUEST, "description must be at most 2000 characters.");
        if (!"PRIVATE".equals(visibility) && !"PUBLISHED".equals(visibility)) throw new ProblemException(HttpStatus.BAD_REQUEST, "visibility must be PRIVATE or PUBLISHED.");
    }
}
