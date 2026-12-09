package com.shashank.unifiedauth.projects;

import com.shashank.unifiedauth.security.PlatformPrincipal;
import org.springframework.stereotype.Component;

/**
 * Resource rules for projects (T065, FR-030). Scope checks happen in {@code @PreAuthorize}; this class answers the per-resource questions.
 * Invisible resources are reported as 404 by callers, visible-but-not-permitted as 403.
 */
@Component
public class ProjectAccessPolicy {

    /** users see their own and published projects; machines see only published ones */
    public boolean visible(PlatformPrincipal p, Project project) {
        if (project.published()) return true;
        return p.isUser() && project.ownerId().equals(p.id());
    }

    /** only the owner, a user, on an active project */
    public boolean editable(PlatformPrincipal p, Project project) {
        return p.isUser() && project.ownerId().equals(p.id()) && !project.archived();
    }

    /** administrators act on any project: the route also demands the project:admin scope */
    public boolean administrable(PlatformPrincipal p) {
        return p.isUser() && p.hasRole("ADMIN");
    }
}
