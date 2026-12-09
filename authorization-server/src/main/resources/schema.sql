-- Authorization Server schema (T028, T034). Idempotent: safe on every start of the file-backed H2 database.
-- Identity model: docs data-model.md. Framework tables: copied from Spring Authorization Server 7.2.0.

CREATE TABLE IF NOT EXISTS user_account (
    id            VARCHAR(40)  NOT NULL PRIMARY KEY,           -- usr_ + UUID; token subject; never reused
    login_name    VARCHAR(80),                                 -- null for federated users
    display_name  VARCHAR(120) NOT NULL,
    email         VARCHAR(200),                                -- display only; NOT unique, never used for linking
    password_hash VARCHAR(100),                                -- delegating encoder format; null for federated users
    enabled       BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMP    NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_user_account_login_name ON user_account (login_name);

CREATE TABLE IF NOT EXISTS user_role (
    user_id VARCHAR(40) NOT NULL,
    role    VARCHAR(20) NOT NULL,
    PRIMARY KEY (user_id, role),
    CONSTRAINT fk_user_role_user FOREIGN KEY (user_id) REFERENCES user_account (id),
    CONSTRAINT ck_user_role_role CHECK (role IN ('USER', 'VIEWER', 'ADMIN'))
);

CREATE TABLE IF NOT EXISTS federated_identity (
    issuer        VARCHAR(300) NOT NULL,
    subject       VARCHAR(255) NOT NULL,
    user_id       VARCHAR(40)  NOT NULL,
    created_at    TIMESTAMP    NOT NULL,
    last_login_at TIMESTAMP,
    PRIMARY KEY (issuer, subject),
    CONSTRAINT uq_federated_identity_user UNIQUE (user_id),     -- one upstream identity per local user
    CONSTRAINT fk_federated_identity_user FOREIGN KEY (user_id) REFERENCES user_account (id)
);

CREATE TABLE IF NOT EXISTS oauth2_registered_client (
    id varchar(100) NOT NULL,
    client_id varchar(100) NOT NULL,
    client_id_issued_at timestamp DEFAULT CURRENT_TIMESTAMP NOT NULL,
    client_secret varchar(200) DEFAULT NULL,
    client_secret_expires_at timestamp DEFAULT NULL,
    client_name varchar(200) NOT NULL,
    client_authentication_methods varchar(1000) NOT NULL,
    authorization_grant_types varchar(1000) NOT NULL,
    redirect_uris varchar(1000) DEFAULT NULL,
    post_logout_redirect_uris varchar(1000) DEFAULT NULL,
    scopes varchar(1000) NOT NULL,
    client_settings varchar(2000) NOT NULL,
    token_settings varchar(2000) NOT NULL,
    PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS oauth2_authorization (
    id varchar(100) NOT NULL,
    registered_client_id varchar(100) NOT NULL,
    principal_name varchar(200) NOT NULL,
    authorization_grant_type varchar(100) NOT NULL,
    authorized_scopes varchar(1000) DEFAULT NULL,
    attributes blob DEFAULT NULL,
    state varchar(500) DEFAULT NULL,
    authorization_code_value blob DEFAULT NULL,
    authorization_code_issued_at timestamp DEFAULT NULL,
    authorization_code_expires_at timestamp DEFAULT NULL,
    authorization_code_metadata blob DEFAULT NULL,
    access_token_value blob DEFAULT NULL,
    access_token_issued_at timestamp DEFAULT NULL,
    access_token_expires_at timestamp DEFAULT NULL,
    access_token_metadata blob DEFAULT NULL,
    access_token_type varchar(100) DEFAULT NULL,
    access_token_scopes varchar(1000) DEFAULT NULL,
    oidc_id_token_value blob DEFAULT NULL,
    oidc_id_token_issued_at timestamp DEFAULT NULL,
    oidc_id_token_expires_at timestamp DEFAULT NULL,
    oidc_id_token_metadata blob DEFAULT NULL,
    refresh_token_value blob DEFAULT NULL,
    refresh_token_issued_at timestamp DEFAULT NULL,
    refresh_token_expires_at timestamp DEFAULT NULL,
    refresh_token_metadata blob DEFAULT NULL,
    user_code_value blob DEFAULT NULL,
    user_code_issued_at timestamp DEFAULT NULL,
    user_code_expires_at timestamp DEFAULT NULL,
    user_code_metadata blob DEFAULT NULL,
    device_code_value blob DEFAULT NULL,
    device_code_issued_at timestamp DEFAULT NULL,
    device_code_expires_at timestamp DEFAULT NULL,
    device_code_metadata blob DEFAULT NULL,
    PRIMARY KEY (id)
);

-- Personal access tokens (data-model.md). Only a keyed hash is stored; status is derived, never stored.
CREATE TABLE IF NOT EXISTS personal_access_token (
    id            VARCHAR(40)  NOT NULL PRIMARY KEY,
    user_id       VARCHAR(40)  NOT NULL,
    name          VARCHAR(80)  NOT NULL,
    lookup_id     CHAR(16)     NOT NULL,
    secret_hash   VARBINARY(32) NOT NULL,
    hash_version  SMALLINT     NOT NULL,
    scopes        VARCHAR(500) NOT NULL,
    tenant        VARCHAR(64),
    created_at    TIMESTAMP    NOT NULL,
    expires_at    TIMESTAMP    NOT NULL,
    last_used_at  TIMESTAMP,
    revoked_at    TIMESTAMP,
    revoked_by    VARCHAR(40),
    CONSTRAINT fk_pat_user FOREIGN KEY (user_id) REFERENCES user_account (id),
    CONSTRAINT ck_pat_name CHECK (CHAR_LENGTH(TRIM(name)) > 0),
    CONSTRAINT ck_pat_scopes CHECK (CHAR_LENGTH(TRIM(scopes)) > 0),
    CONSTRAINT ck_pat_expiry CHECK (expires_at > created_at AND expires_at <= DATEADD('DAY', 90, created_at))
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_pat_lookup ON personal_access_token (lookup_id);
CREATE INDEX IF NOT EXISTS ix_pat_user ON personal_access_token (user_id);
