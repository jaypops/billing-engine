-- Add migration script here
ALTER TABLE payment_attempts
    DROP CONSTRAINT payment_attempts_review_reason_check;

ALTER TABLE payment_attempts
    ADD CONSTRAINT payment_attempts_review_reason_check
    CHECK (review_reason IN (
        'amount_mismatch',
        'currency_mismatch',
        'reference_mismatch',
        'subscription_not_pending',
        'late_success_after_failure',
        'no_reusable_authorization'
    ));

COMMENT ON COLUMN payment_attempts.review_reason IS
    'Reason the attempt was flagged for review; NULL means no review needed. First reason wins. no_reusable_authorization: paid, but no authorization that can be charged again.';