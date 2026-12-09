-- Service A database (data-model.md §project). Idempotent: safe on every start.
CREATE TABLE IF NOT EXISTS project (
    id          VARCHAR(20)   NOT NULL PRIMARY KEY,
    owner_id    VARCHAR(40)   NOT NULL,
    name        VARCHAR(120)  NOT NULL,
    description VARCHAR(2000),
    visibility  VARCHAR(10)   NOT NULL,
    status      VARCHAR(10)   NOT NULL,
    version     BIGINT        NOT NULL DEFAULT 0,
    created_at  TIMESTAMP     NOT NULL,
    updated_at  TIMESTAMP     NOT NULL,
    CONSTRAINT project_visibility_ck CHECK (visibility IN ('PRIVATE', 'PUBLISHED')),
    CONSTRAINT project_status_ck CHECK (status IN ('ACTIVE', 'ARCHIVED')),
    CONSTRAINT project_name_ck CHECK (CHAR_LENGTH(TRIM(name)) > 0)
);
CREATE INDEX IF NOT EXISTS project_owner_ix ON project (owner_id);
CREATE TABLE IF NOT EXISTS seed_marker (name VARCHAR(40) NOT NULL PRIMARY KEY, loaded_at TIMESTAMP NOT NULL);
