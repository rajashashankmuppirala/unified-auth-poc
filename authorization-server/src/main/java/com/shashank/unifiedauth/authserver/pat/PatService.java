package com.shashank.unifiedauth.authserver.pat;

import com.shashank.unifiedauth.authserver.identity.PermissionModel;
import com.shashank.unifiedauth.authserver.identity.UserAccount;
import com.shashank.unifiedauth.authserver.identity.UserRepository;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

/**
 * PAT lifecycle (T100, FR-009 to FR-017). Creation is all-or-nothing: scopes the user lacks, the creating token lacks, or that a PAT may never hold produce a
 * 403 and create nothing. Validation reflects the owner's CURRENT permissions and enabled state, so a role change takes effect on the next request.
 */
@Service
public class PatService {

    /** the only scopes a PAT may ever carry (never report:system, pat:manage, identity:admin) */
    public static final Set<String> GRANTABLE = Set.of("project:read", "project:write", "project:admin", "report:read", "report:generate", "report:admin");

    public record Created(PersonalAccessToken pat, String token) { }
    public record Valid(PersonalAccessToken pat, UserAccount owner, List<String> roles, Set<String> effectiveScopes) { }

    private final PatRepository repo;
    private final PatHasher hasher;
    private final UserRepository users;
    private final PatHasher.Properties props;
    private final Clock clock;

    public PatService(PatRepository repo, PatHasher hasher, UserRepository users, PatHasher.Properties props, Clock clock) {
        this.repo = repo; this.hasher = hasher; this.users = users; this.props = props; this.clock = clock;
    }

    /** @param carried the scopes of the creating (identity-api) token */
    public Created create(String userId, String name, Set<String> requested, Set<String> carried, Instant expiresAt) {
        Instant now = clock.instant();
        if (name == null || name.isBlank() || name.strip().length() > 80) throw new PatException(HttpStatus.BAD_REQUEST, "name must be 1 to 80 characters.");
        if (requested == null || requested.isEmpty()) throw new PatException(HttpStatus.BAD_REQUEST, "At least one scope is required.");
        UserAccount owner = users.findById(userId).filter(UserAccount::enabled).orElseThrow(() -> new PatException(HttpStatus.FORBIDDEN, "The account cannot create tokens."));
        Set<String> userMay = new HashSet<>(PermissionModel.scopesFor(users.rolesOf(userId)));
        for (String s : requested) {
            if (!GRANTABLE.contains(s) || !userMay.contains(s) || !carried.contains(s)) throw new PatException(HttpStatus.FORBIDDEN, "insufficient_scope");
        }
        Instant expiry = expiresAt == null ? now.plus(props.defaultTtl()) : expiresAt;
        if (!expiry.isAfter(now) || expiry.isAfter(now.plus(props.maxTtl()))) throw new PatException(HttpStatus.BAD_REQUEST, "expiresAt must be in the future and at most 90 days away.");
        if (repo.unrevokedNameExists(userId, name.strip())) throw new PatException(HttpStatus.CONFLICT, "A token with this name already exists.");
        PatCodec.Generated g = PatCodec.generate();
        PersonalAccessToken pat = new PersonalAccessToken("patid_" + UUID.randomUUID().toString().replace("-", ""), userId, name.strip(), g.lookupId(), new ArrayList<>(new TreeSet<>(requested)), null, now, expiry, null, null, null);
        repo.insert(pat, hasher.hash(PatHasher.CURRENT_VERSION, g.token()), PatHasher.CURRENT_VERSION);
        return new Created(pat, g.token());
    }

    /** a present PAT, active, owner enabled; empty for every other case, without saying which */
    public Optional<Valid> validate(String token) {
        Optional<String> lookup = PatCodec.lookupId(token);
        Optional<PatRepository.Stored> stored = lookup.flatMap(repo::findByLookupId);
        int version = stored.map(PatRepository.Stored::hashVersion).orElse(PatHasher.CURRENT_VERSION);
        byte[] computed = hasher.hash(version, token == null ? "" : token);          // one HMAC whether or not the PAT exists
        if (stored.isEmpty() || !java.security.MessageDigest.isEqual(stored.get().secretHash(), computed)) return Optional.empty();
        Instant now = clock.instant();
        PersonalAccessToken pat = stored.get().token();
        if (pat.status(now) != PatStatus.ACTIVE) return Optional.empty();
        Optional<UserAccount> owner = users.findById(pat.userId()).filter(UserAccount::enabled);
        if (owner.isEmpty()) return Optional.empty();
        List<String> roles = users.rolesOf(pat.userId());
        Set<String> effective = new TreeSet<>(pat.scopes());
        effective.retainAll(PermissionModel.scopesFor(roles));                          // permissions removed after creation are already gone
        repo.touchLastUsed(pat.id(), now);
        return Optional.of(new Valid(pat, owner.get(), roles, effective));
    }

    /** the same checks as {@link #validate}, for a PAT already identified by its id (delegation re-validates the source credential, FR-056) */
    public Optional<Valid> validateById(String id) {
        Optional<PersonalAccessToken> found = repo.findById(id);
        if (found.isEmpty() || found.get().status(clock.instant()) != PatStatus.ACTIVE) return Optional.empty();
        PersonalAccessToken pat = found.get();
        Optional<UserAccount> owner = users.findById(pat.userId()).filter(UserAccount::enabled);
        if (owner.isEmpty()) return Optional.empty();
        List<String> roles = users.rolesOf(pat.userId());
        Set<String> effective = new TreeSet<>(pat.scopes());
        effective.retainAll(PermissionModel.scopesFor(roles));
        return Optional.of(new Valid(pat, owner.get(), roles, effective));
    }

    public List<PersonalAccessToken> listOwn(String userId) { return repo.listByUser(userId); }
    public List<PersonalAccessToken> listAll() { return repo.listAll(); }

    /** @return true if the token exists and belongs to the user (an owner never learns whether another user's id exists) */
    public boolean revokeOwn(String userId, String id) {
        Optional<PersonalAccessToken> pat = repo.findById(id).filter(p -> p.userId().equals(userId));
        if (pat.isEmpty()) return false;
        repo.revoke(id, userId, clock.instant());
        return true;
    }

    public boolean revokeAny(String adminId, String id) {
        if (repo.findById(id).isEmpty()) return false;
        repo.revoke(id, adminId, clock.instant());
        return true;
    }

    public PatStatus statusOf(PersonalAccessToken pat) { return pat.status(clock.instant()); }
}
