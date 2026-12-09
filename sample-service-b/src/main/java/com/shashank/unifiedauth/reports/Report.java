package com.shashank.unifiedauth.reports;

import java.time.Instant;

/** A report as stored. {@code projectId} is a plain reference by value, never an authority. */
public record Report(String id, String ownerId, String projectId, String title, String content, String visibility, String createdByActor, Instant createdAt, Instant rebuiltAt) {
    public boolean published() { return "PUBLISHED".equals(visibility); }
}
