-- The dashboard's own tables. Each Canopy product owns and migrates its own.
CREATE TABLE dashboard.admins (
    email    TEXT PRIMARY KEY CHECK (email <> '' AND email = lower(email)),
    added_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    added_by TEXT NOT NULL
);

CREATE TABLE dashboard.admin_permissions (
    email      TEXT NOT NULL REFERENCES dashboard.admins(email) ON DELETE CASCADE,
    permission TEXT NOT NULL, -- <module>.<permission>
    PRIMARY KEY (email, permission)
);

CREATE TABLE dashboard.sessions (
    token_hash BYTEA PRIMARY KEY,
    email      TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    seen_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_sessions_email ON dashboard.sessions (email);

-- Who did what, including who looked at browsing history.
CREATE TABLE dashboard.audit_log (
    id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor   TEXT NOT NULL,
    module  TEXT NOT NULL,
    action  TEXT NOT NULL,
    target  TEXT NOT NULL DEFAULT '',
    details JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_audit_log_actor ON dashboard.audit_log (actor, id);
