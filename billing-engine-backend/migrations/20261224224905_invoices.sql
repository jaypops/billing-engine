-- Add migration script here
CREATE TABLE invoices (
    id              UUID PRIMARY KEY,
    number          BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,
    subscription_id UUID NOT NULL REFERENCES subscriptions(id) ON DELETE RESTRICT,
    period_number   INT NOT NULL CHECK (period_number > 0),
    amount          BIGINT NOT NULL CHECK (amount > 0),
    currency        TEXT NOT NULL CHECK (currency IN ('NGN')),
    status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'paid', 'void')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    paid_at         TIMESTAMPTZ,
    UNIQUE (subscription_id, period_number)
);

ALTER TABLE payment_attempts ADD COLUMN invoice_id UUID REFERENCES invoices(id);