-- Add migration script here
CREATE TABLE jobs (
    id         UUID PRIMARY KEY,
    kind       TEXT NOT NULL,
    payload    TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL DEFAULT 'queued'
               CHECK (status IN ('queued', 'running', 'done', 'dead')),
    attempts   INT NOT NULL DEFAULT 0,
    run_at     TIMESTAMPTZ NOT NULL,
    locked_at  TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX jobs_ready ON jobs (run_at) WHERE status = 'queued';