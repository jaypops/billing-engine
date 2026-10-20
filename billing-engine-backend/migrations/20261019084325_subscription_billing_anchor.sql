-- Add migration script here
ALTER TABLE subscriptions
    ADD COLUMN billing_anchor TIMESTAMPTZ;

ALTER TABLE subscriptions
    ADD COLUMN period_number INTEGER NOT NULL DEFAULT 0,
    ADD CONSTRAINT subscriptions_period_number_nonneg
        CHECK (period_number >= 0);

ALTER TABLE subscriptions
    ADD CONSTRAINT subscriptions_anchor_period_coherent
        CHECK ((billing_anchor IS NULL) = (period_number = 0));

ALTER TABLE subscriptions
    ADD CONSTRAINT subscriptions_period_fields_coherent
    CHECK (
        (current_period_start IS NULL) = (period_number = 0)
        AND (current_period_end IS NULL) = (period_number = 0)
    );