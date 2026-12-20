-- Add migration script here
CREATE TABLE one_time_codes (
    id          UUID PRIMARY KEY,
    user_id     UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose     TEXT NOT NULL,
    code_hmac   BYTEA NOT NULL,
    attempts    SMALLINT NOT NULL DEFAULT 0,
    expires_at  TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT one_time_codes_purpose_check
        CHECK (purpose IN ('email_verification', 'password_reset')),
    CONSTRAINT one_time_codes_code_hmac_len_check
        CHECK (octet_length(code_hmac) = 32),
    CONSTRAINT one_time_codes_attempts_check
        CHECK (attempts >= 0),
    CONSTRAINT one_time_codes_expiry_check
        CHECK (expires_at > created_at)
);

-- At most one live (unconsumed) code per user and purpose. Issuing a new
-- code must consume the old one first, in the same transaction.
CREATE UNIQUE INDEX one_time_codes_one_live_per_purpose
    ON one_time_codes (user_id, purpose)
    WHERE consumed_at IS NULL;

-- Resend cooldown: find the most recent code for a user and purpose,
-- including consumed ones.
CREATE INDEX one_time_codes_latest_idx
    ON one_time_codes (user_id, purpose, created_at DESC);