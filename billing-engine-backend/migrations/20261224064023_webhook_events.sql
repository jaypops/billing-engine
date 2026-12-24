-- Add migration script here
CREATE TABLE webhook_events (
    id UUID PRIMARY KEY,
    body_hash TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    body TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at TIMESTAMPTZ
);