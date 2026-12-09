package com.shashank.unifiedauth.reports;

import com.shashank.unifiedauth.security.PlatformPrincipal;
import org.springframework.stereotype.Component;

/** Resource rules for reports (T066): machines see only published reports; users see their own and published ones. */
@Component
public class ReportAccessPolicy {

    public boolean visible(PlatformPrincipal p, Report r) {
        if (r.published()) return true;
        return p.isUser() && r.ownerId().equals(p.id());
    }

    /** the internal rebuild: a machine, and only the machine service-a (no actor: it acts as itself) */
    public boolean mayRebuild(PlatformPrincipal p) { return p.isMachine() && "service-a".equals(p.id()) && p.actor() == null; }

    public boolean administrable(PlatformPrincipal p) { return p.isUser() && p.hasRole("ADMIN"); }
}
