package com.shashank.unifiedauth.authserver.exchange;

import java.util.Optional;

/** Resolves one kind of subject token. Empty means "not acceptable" (unknown, expired, revoked, wrong classification, disabled owner). */
public interface SubjectResolver {

    ResolvedSubject.Kind kind();

    Optional<ResolvedSubject> resolve(String subjectToken);
}
