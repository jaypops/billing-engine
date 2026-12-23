-- Add migration script here
-- Google-only accounts have no password.
ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;

CREATE TABLE oauth_identities (
    id               UUID PRIMARY KEY,
    user_id          UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider         TEXT NOT NULL,
    provider_subject TEXT NOT NULL,
    -- The email Google reported when the identity was linked. Informational:
    -- sign-in matches on provider_subject, never on this.
    email            TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT oauth_identities_provider_check CHECK (provider IN ('google')),
    CONSTRAINT oauth_identities_subject_key UNIQUE (provider, provider_subject),
    -- One Google identity per user.
    CONSTRAINT oauth_identities_user_provider_key UNIQUE (user_id, provider)
);

CREATE INDEX oauth_identities_user_id_idx ON oauth_identities (user_id);