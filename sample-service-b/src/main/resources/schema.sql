-- Service B database (data-model.md §report). Idempotent: safe on every start.
CREATE TABLE IF NOT EXISTS report (
    id               VARCHAR(40)   NOT NULL PRIMARY KEY,
    owner_id         VARCHAR(40)   NOT NULL,
    project_id       VARCHAR(20),
    title            VARCHAR(160)  NOT NULL,
    content          VARCHAR(4000),
    visibility       VARCHAR(10)   NOT NULL,
    created_by_actor VARCHAR(40),
    created_at       TIMESTAMP     NOT NULL,
    rebuilt_at       TIMESTAMP,
    CONSTRAINT report_visibility_ck CHECK (visibility IN ('PRIVATE', 'PUBLISHED')),
    CONSTRAINT report_title_ck CHECK (CHAR_LENGTH(TRIM(title)) > 0)
);
CREATE INDEX IF NOT EXISTS report_owner_ix ON report (owner_id);
CREATE TABLE IF NOT EXISTS seed_marker (name VARCHAR(40) NOT NULL PRIMARY KEY, loaded_at TIMESTAMP NOT NULL);
