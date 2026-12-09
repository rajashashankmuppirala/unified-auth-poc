package com.shashank.unifiedauth.projects;

import java.time.Instant;

/** A project as stored (data-model.md §project). Ownership comes from the token subject only. */
public record Project(String id, String ownerId, String name, String description, String visibility, String status, long version, Instant createdAt, Instant updatedAt) {
    public boolean published() { return "PUBLISHED".equals(visibility); }
    public boolean archived() { return "ARCHIVED".equals(status); }
}
