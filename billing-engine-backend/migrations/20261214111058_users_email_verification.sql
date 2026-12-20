-- Add migration script here
-- Email verification: NULL means unverified. No default, so new signups
-- start unverified.
ALTER TABLE users
    ADD COLUMN email_verified_at TIMESTAMPTZ;

-- Everyone who exists today predates verification. Mark them verified so
-- the new login check does not lock out existing accounts.
UPDATE users
   SET email_verified_at = created_at
 WHERE email_verified_at IS NULL;

-- Emails are lowercased by the handlers; make the database enforce it too.
ALTER TABLE users
    ADD CONSTRAINT users_email_lowercase_check CHECK (email = lower(email));

-- Postgres does not index foreign keys automatically. Password reset deletes
-- every session for a user, and ON DELETE CASCADE does the same.
CREATE INDEX sessions_user_id_idx ON sessions (user_id);