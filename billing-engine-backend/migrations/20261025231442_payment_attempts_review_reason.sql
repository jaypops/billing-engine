-- Add migration script here
ALTER TABLE payment_attempts
    ADD COLUMN review_reason TEXT;

ALTER TABLE payment_attempts
    ADD CONSTRAINT payment_attempts_review_reason_check
    CHECK (review_reason IN (
        'amount_mismatch',
        'currency_mismatch',
        'reference_mismatch',
        'subscription_not_pending',
        'late_success_after_failure'
    ));

COMMENT ON COLUMN payment_attempts.review_reason IS
    'Reason the attempt was flagged for review; NULL means no review needed. First reason wins.';