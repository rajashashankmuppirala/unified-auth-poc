package com.shashank.unifiedauth.authserver.identity;

import java.time.Instant;

/** A local human account (data-model.md user_account). The id is the token subject. */
public record UserAccount(String id, String loginName, String displayName, String email, String passwordHash,
                          boolean enabled, Instant createdAt) {
}
