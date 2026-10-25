-- Add migration script here
CREATE UNIQUE INDEX payment_attempts_one_open_per_subscription
ON payment_attempts (subscription_id)
WHERE status IN ('pending', 'unknown');