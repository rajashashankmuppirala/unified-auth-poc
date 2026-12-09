package com.shashank.unifiedauth.authserver.identity;

import com.shashank.unifiedauth.authserver.config.UagpProperties;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Maps an upstream identity to a local user (T040, FR-006, AC-067). The only key is (issuer, subject) from a trusted
 * issuer. Email is display text and is never used to find or link accounts; upstream roles and groups are never read.
 * A first sign-in creates a VIEWER (least privilege). A disabled local record refuses sign-in.
 */
@Service
public class FederatedIdentityService {

    private static final Logger log = LoggerFactory.getLogger(FederatedIdentityService.class);

    private final UserRepository users;
    private final FederatedIdentityRepository links;
    private final UagpProperties props;
    private final TransactionTemplate tx;

    public FederatedIdentityService(UserRepository users, FederatedIdentityRepository links, UagpProperties props, PlatformTransactionManager tm) {
        this.users = users;
        this.links = links;
        this.props = props;
        this.tx = new TransactionTemplate(tm);
    }

    /** @return the local user for this upstream identity (created on first sign-in) */
    public UserAccount resolve(String issuer, String subject, String displayName, String email) {
        if (issuer == null || !props.federation().trustedIssuers().contains(issuer)) throw new FederatedLoginException("untrusted issuer");
        if (subject == null || subject.isBlank()) throw new FederatedLoginException("missing subject");
        String userId = links.findUserId(issuer, subject).orElseGet(() -> create(issuer, subject, displayName, email));
        UserAccount user = users.findById(userId).orElseThrow(() -> new FederatedLoginException("linked user is missing"));
        if (!user.enabled()) throw new FederatedLoginException("local user is disabled");
        links.touch(issuer, subject);
        return user;
    }

    private String create(String issuer, String subject, String displayName, String email) {
        String id = "usr_" + UUID.randomUUID();
        try {
            tx.executeWithoutResult(s -> {
                users.insert(new UserAccount(id, null, displayName == null || displayName.isBlank() ? subject : truncate(displayName, 120),
                        email == null ? null : truncate(email, 200), null, true, Instant.now()), Set.of("VIEWER"));
                links.link(issuer, subject, id);
            });
            log.info("Created local user {} for a federated identity", id);
            com.shashank.unifiedauth.authserver.audit.AuthServerEvents.federatedAccountCreated(id, "upstream");
            return id;
        } catch (DuplicateKeyException race) {
            // another request linked the same identity first: use that one
            return links.findUserId(issuer, subject).orElseThrow(() -> race);
        }
    }

    private static String truncate(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max);
    }
}
