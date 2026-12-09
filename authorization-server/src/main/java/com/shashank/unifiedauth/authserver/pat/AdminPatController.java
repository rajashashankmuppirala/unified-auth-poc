package com.shashank.unifiedauth.authserver.pat;

import com.shashank.unifiedauth.authserver.identity.UserRepository;
import com.shashank.unifiedauth.security.CurrentPrincipal;
import com.shashank.unifiedauth.security.PlatformPrincipal;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Administrator operations (T104, FR-013, FR-063): identity:admin scope AND the ADMIN role. Changes take effect on the next introspection, exchange or request. */
@RestController
@RequestMapping("/api/admin")
public class AdminPatController {

    private static final Set<String> ROLES = Set.of("USER", "VIEWER", "ADMIN");
    private final PatService pats;
    private final UserRepository users;

    public AdminPatController(PatService pats, UserRepository users) { this.pats = pats; this.users = users; }

    private static PlatformPrincipal admin() {
        PlatformPrincipal p = PatController.interactiveUser();
        if (!p.hasRole("ADMIN")) throw new org.springframework.security.access.AccessDeniedException("administrator role required");
        return p;
    }

    @GetMapping("/pats")
    @PreAuthorize("hasAuthority('SCOPE_identity:admin') and hasRole('ADMIN')")
    public List<PatDtos.PatMetadata> listAll() {
        admin();
        return pats.listAll().stream().map(t -> PatDtos.PatMetadata.of(t, pats.statusOf(t))).toList();
    }

    @DeleteMapping("/pats/{id}")
    @PreAuthorize("hasAuthority('SCOPE_identity:admin') and hasRole('ADMIN')")
    public ResponseEntity<Void> revoke(@PathVariable String id) {
        String adminId = admin().id();
        boolean done = pats.revokeAny(adminId, id);
        if (done) com.shashank.unifiedauth.authserver.audit.AuthServerEvents.patRevoked(adminId, id, "administrator");
        return done ? ResponseEntity.noContent().build() : ResponseEntity.notFound().build();
    }

    @PostMapping("/users/{id}/disable")
    @PreAuthorize("hasAuthority('SCOPE_identity:admin') and hasRole('ADMIN')")
    public ResponseEntity<Void> disable(@PathVariable String id) {
        String adminId = admin().id();
        var user = users.findById(id);
        if (user.isEmpty()) return ResponseEntity.notFound().build();
        if (user.get().enabled() && users.rolesOf(id).contains("ADMIN") && users.countEnabledAdmins() <= 1) throw new PatException(HttpStatus.CONFLICT, "The last administrator cannot be disabled.");
        users.setEnabled(id, false);
        com.shashank.unifiedauth.authserver.audit.AuthServerEvents.userStatus("disabled", adminId, id);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/users/{id}/enable")
    @PreAuthorize("hasAuthority('SCOPE_identity:admin') and hasRole('ADMIN')")
    public ResponseEntity<Void> enable(@PathVariable String id) {
        String adminId = admin().id();
        if (users.findById(id).isEmpty()) return ResponseEntity.notFound().build();
        users.setEnabled(id, true);
        com.shashank.unifiedauth.authserver.audit.AuthServerEvents.userStatus("enabled", adminId, id);
        return ResponseEntity.noContent().build();
    }

    @PutMapping("/users/{id}/roles")
    @PreAuthorize("hasAuthority('SCOPE_identity:admin') and hasRole('ADMIN')")
    public ResponseEntity<Void> roles(@PathVariable String id, @RequestBody PatDtos.RolesUpdate in) {
        String adminId = admin().id();
        var user = users.findById(id);
        if (user.isEmpty()) return ResponseEntity.notFound().build();
        Set<String> next = in.roles() == null ? Set.of() : new HashSet<>(in.roles());
        if (next.isEmpty() || !ROLES.containsAll(next)) throw new PatException(HttpStatus.BAD_REQUEST, "roles must be a non-empty subset of USER, VIEWER, ADMIN.");
        if (users.rolesOf(id).contains("ADMIN") && !next.contains("ADMIN") && user.get().enabled() && users.countEnabledAdmins() <= 1) throw new PatException(HttpStatus.CONFLICT, "The last administrator cannot lose the ADMIN role.");
        users.replaceRoles(id, next);
        com.shashank.unifiedauth.authserver.audit.AuthServerEvents.userRoles(adminId, id, String.join(",", new java.util.TreeSet<>(next)));
        return ResponseEntity.noContent().build();
    }
}
