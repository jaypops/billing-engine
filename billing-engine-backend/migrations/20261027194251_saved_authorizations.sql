-- Add migration script here
CREATE TABLE saved_authorizations (
    id UUID PRIMARY KEY,
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE RESTRICT,
    payment_attempt_id UUID NOT NULL REFERENCES payment_attempts(id) ON DELETE RESTRICT,
    ciphertext BYTEA NOT NULL,
    nonce BYTEA NOT NULL,
    key_version SMALLINT NOT NULL,
    card_last_four TEXT,
    card_brand TEXT,
    card_expiry_month SMALLINT,
    card_expiry_year SMALLINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT saved_authorizations_payment_attempt_id_key UNIQUE (payment_attempt_id),
    CONSTRAINT saved_authorizations_ciphertext_len CHECK (octet_length(ciphertext) >= 16),
    CONSTRAINT saved_authorizations_nonce_len CHECK (octet_length(nonce) = 12),
    CONSTRAINT saved_authorizations_key_version_positive CHECK (key_version > 0),
    CONSTRAINT saved_authorizations_card_last_four_format CHECK (card_last_four ~ '^[0-9]{4}$'),
    CONSTRAINT saved_authorizations_card_expiry_month_range CHECK (card_expiry_month BETWEEN 1 AND 12),
    CONSTRAINT saved_authorizations_card_expiry_year_range CHECK (card_expiry_year BETWEEN 2000 AND 2099)
);

COMMENT ON TABLE saved_authorizations IS
    'Stores card authorization data encrypted with AES-256-GCM. The associated data passed to encrypt/decrypt is the attempt id''s bytes (payment_attempt_id::text::bytea). Both the ciphertext and nonce must be supplied to decrypt along with that same associated data, or decryption will fail.';