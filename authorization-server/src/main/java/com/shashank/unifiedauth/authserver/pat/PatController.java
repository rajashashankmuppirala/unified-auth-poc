package com.shashank.unifiedauth.authserver.pat;

import com.shashank.unifiedauth.security.CurrentPrincipal;
import com.shashank.unifiedauth.security.PlatformPrincipal;
import java.util.HashSet;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Own PAT management (T103). Only an interactive user may manage PATs: PAT and machine origins get 403. The token appears in the creation response and
 * nowhere else. Another user's PAT id is a 404, so existence is not disclosed.
 */
@RestController
@RequestMapping("/api/pats")
public class PatController {

    private final PatService pats;

    public PatController(PatService pats) { this.pats = pats; }

    static PlatformPrincipal interactiveUser() {
        PlatformPrincipal p = CurrentPrincipal.require();
        if (!p.isUser() || !"interactive".equals(p.authMethod())) throw new AccessDeniedException("interactive sign-in required");
        return p;
    }

    @PostMapping
    @PreAuthorize("hasAuthority('SCOPE_pat:manage')")
    public ResponseEntity<PatDtos.PatCreated> create(@RequestBody PatDtos.PatCreate in) {
        PlatformPrincipal p = interactiveUser();
        var created = pats.create(p.id(), in.name(), in.scopes() == null ? java.util.Set.of() : new HashSet<>(in.scopes()), p.scopes(), in.expiresAt());
        var m = created.pat();
        com.shashank.unifiedauth.authserver.audit.AuthServerEvents.patCreated(p.id(), m.id(), m.scopes().size());
        return ResponseEntity.status(HttpStatus.CREATED).header("Cache-Control", "no-store").header("Pragma", "no-cache")
                .body(new PatDtos.PatCreated(m.id(), m.userId(), m.name(), m.lookupId(), m.scopes(), m.createdAt(), m.expiresAt(), null, null, PatStatus.ACTIVE.name(), created.token()));
    }

    @GetMapping
    @PreAuthorize("hasAuthority('SCOPE_pat:manage')")
    public List<PatDtos.PatMetadata> list() {
        PlatformPrincipal p = interactiveUser();
        return pats.listOwn(p.id()).stream().map(t -> PatDtos.PatMetadata.of(t, pats.statusOf(t))).toList();
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasAuthority('SCOPE_pat:manage')")
    public ResponseEntity<Void> revoke(@PathVariable String id) {
        PlatformPrincipal p = interactiveUser();
        boolean done = pats.revokeOwn(p.id(), id);
        if (done) com.shashank.unifiedauth.authserver.audit.AuthServerEvents.patRevoked(p.id(), id, "owner");
        return done ? ResponseEntity.noContent().build() : ResponseEntity.notFound().build();
    }
}
