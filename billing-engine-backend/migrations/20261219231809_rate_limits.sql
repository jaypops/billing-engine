-- Add migration script here
-- Fixed-window counters. `key` is a SHA-256 of "action:kind:identifier", so
-- no email address or IP is stored here.
CREATE TABLE rate_limits (
    key          TEXT        NOT NULL,
    window_start TIMESTAMPTZ NOT NULL,
    count        INTEGER     NOT NULL,
    PRIMARY KEY (key, window_start),
    CONSTRAINT rate_limits_count_check CHECK (count > 0)
);

-- For the hourly purge of old windows.
CREATE INDEX rate_limits_window_start_idx ON rate_limits (window_start);