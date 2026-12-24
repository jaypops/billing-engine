//! Pure decision logic for verifying a payment attempt.
//!
//! Nothing in here touches the database or the network. The caller fetches the
//! attempt, calls Paystack with no transaction open, then asks these functions
//! what to do and acts on the answer:
//!
//! - `Settle`: run the settle transaction (success + authorization + activate).
//! - `MarkFailed`: move the attempt to `failed`.
//! - `Mismatch(reason)`: move the attempt to `unknown`, record the reason, log
//!   loudly, never activate.
//! - `LateSuccess`: record `late_success_after_failure`; the status stays failed.
//! - `NoChange(why)`: write nothing. `why` says what to tell the caller.
//!
//! Network errors and unparseable responses never reach these functions: the
//! handler returns an error and changes nothing.

use chrono::{DateTime, Duration, Utc};

use super::model::{PaymentAttempt, PaymentStatus, ReviewReason};
use crate::paystack::types::TransactionStatus;

/// How long an `unknown` attempt must exist before a Paystack 404 is believed.
pub const NOT_FOUND_GRACE_MINUTES: i64 = 15;

/// The parts of Paystack's verify response that the decision needs.
pub struct VerifiedTransaction<'a> {
    pub status: TransactionStatus,
    pub reference: &'a str,
    /// Integer kobo, as returned by Paystack.
    pub amount: i64,
    pub currency: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyOutcome {
    Settle,
    MarkFailed,
    Mismatch(ReviewReason),
    LateSuccess,
    NoChange(NoChangeReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoChangeReason {
    /// The attempt is already `success`.
    AlreadySettled,
    /// The attempt is already `failed`.
    AlreadyFailed,
    /// Paystack says abandoned or in progress; verify again later.
    StillInProgress,
    /// Paystack returned a status this code does not know.
    UnrecognisedStatus,
    /// Paystack reports failure or reversal for an attempt we settled.
    FailureReportedAfterSuccess,
    /// Paystack 404, but the unknown attempt is younger than the grace period.
    NotFoundYet,
    /// Paystack 404 for a pending attempt; initialize may still be in flight.
    NotFoundWhilePending,
}

impl NoChangeReason {
    /// True when a human should look at the log line, not just a retry.
    pub fn needs_attention(&self) -> bool {
        matches!(
            self,
            Self::FailureReportedAfterSuccess | Self::UnrecognisedStatus
        )
    }
}

/// Decide what to do when Paystack answered with a transaction status.
pub fn interpret_verify(attempt: &PaymentAttempt, tx: &VerifiedTransaction<'_>) -> VerifyOutcome {
    // Exhaustive on purpose: no wildcard arm. A new TransactionStatus variant
    // must be handled here before the code compiles.
    match tx.status {
        TransactionStatus::Success => interpret_success(attempt, tx),
        TransactionStatus::Failed | TransactionStatus::Reversed => interpret_failure(attempt),
        TransactionStatus::Abandoned
        | TransactionStatus::Ongoing
        | TransactionStatus::Pending
        | TransactionStatus::Processing
        | TransactionStatus::Queued => VerifyOutcome::NoChange(NoChangeReason::StillInProgress),
        TransactionStatus::Unknown => VerifyOutcome::NoChange(NoChangeReason::UnrecognisedStatus),
    }
}

/// Decide what to do when Paystack says it does not know the reference (404).
pub fn interpret_not_found(attempt: &PaymentAttempt, now: DateTime<Utc>) -> VerifyOutcome {
    match attempt.status {
        PaymentStatus::Unknown => {
            let age = now - attempt.created_at;
            if age >= Duration::minutes(NOT_FOUND_GRACE_MINUTES) {
                VerifyOutcome::MarkFailed
            } else {
                VerifyOutcome::NoChange(NoChangeReason::NotFoundYet)
            }
        }
        PaymentStatus::Pending => VerifyOutcome::NoChange(NoChangeReason::NotFoundWhilePending),
        PaymentStatus::Failed => VerifyOutcome::NoChange(NoChangeReason::AlreadyFailed),
        PaymentStatus::Success => VerifyOutcome::NoChange(NoChangeReason::AlreadySettled),
    }
}

fn interpret_success(attempt: &PaymentAttempt, tx: &VerifiedTransaction<'_>) -> VerifyOutcome {
    match attempt.status {
        PaymentStatus::Success => VerifyOutcome::NoChange(NoChangeReason::AlreadySettled),
        // `failed` is terminal. A late success is flagged, never transitioned.
        PaymentStatus::Failed => VerifyOutcome::LateSuccess,
        PaymentStatus::Pending | PaymentStatus::Unknown => match first_mismatch(attempt, tx) {
            Some(reason) => VerifyOutcome::Mismatch(reason),
            None => VerifyOutcome::Settle,
        },
    }
}

fn interpret_failure(attempt: &PaymentAttempt) -> VerifyOutcome {
    match attempt.status {
        PaymentStatus::Pending | PaymentStatus::Unknown => VerifyOutcome::MarkFailed,
        PaymentStatus::Failed => VerifyOutcome::NoChange(NoChangeReason::AlreadyFailed),
        PaymentStatus::Success => {
            VerifyOutcome::NoChange(NoChangeReason::FailureReportedAfterSuccess)
        }
    }
}

/// Success needs four matches: status, reference, amount and currency. The
/// status is already known to be success here, so this checks the other three.
/// When more than one differs, the first in this order wins.
fn first_mismatch(attempt: &PaymentAttempt, tx: &VerifiedTransaction<'_>) -> Option<ReviewReason> {
    if tx.reference != attempt.reference {
        Some(ReviewReason::ReferenceMismatch)
    } else if tx.amount != attempt.amount {
        Some(ReviewReason::AmountMismatch)
    } else if tx.currency != attempt.currency {
        Some(ReviewReason::CurrencyMismatch)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn attempt(status: PaymentStatus) -> PaymentAttempt {
        PaymentAttempt {
            id: Uuid::now_v7(),
            subscription_id: Uuid::now_v7(),
            reference: "pay-test".to_string(),
            amount: 150_000,
            currency: "NGN".to_string(),
            status,
            review_reason: None,
            authorization_url: None,
            access_code: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn tx(status: TransactionStatus) -> VerifiedTransaction<'static> {
        VerifiedTransaction {
            status,
            reference: "pay-test",
            amount: 150_000,
            currency: "NGN",
        }
    }

    fn aged(status: PaymentStatus, minutes: i64) -> PaymentAttempt {
        let mut a = attempt(status);
        a.created_at = Utc::now() - Duration::minutes(minutes);
        a
    }

    // --- interpret_verify: success ------------------------------------------

    #[test]
    fn success_with_all_matches_settles_pending_and_unknown() {
        for status in [PaymentStatus::Pending, PaymentStatus::Unknown] {
            assert_eq!(
                interpret_verify(&attempt(status), &tx(TransactionStatus::Success)),
                VerifyOutcome::Settle,
                "{status:?}"
            );
        }
    }

    #[test]
    fn success_with_wrong_reference_is_a_reference_mismatch() {
        let t = VerifiedTransaction {
            reference: "pay-other",
            ..tx(TransactionStatus::Success)
        };
        assert_eq!(
            interpret_verify(&attempt(PaymentStatus::Pending), &t),
            VerifyOutcome::Mismatch(ReviewReason::ReferenceMismatch)
        );
    }

    #[test]
    fn success_with_wrong_amount_is_an_amount_mismatch() {
        let t = VerifiedTransaction {
            amount: 100,
            ..tx(TransactionStatus::Success)
        };
        assert_eq!(
            interpret_verify(&attempt(PaymentStatus::Pending), &t),
            VerifyOutcome::Mismatch(ReviewReason::AmountMismatch)
        );
    }

    #[test]
    fn success_with_wrong_currency_is_a_currency_mismatch() {
        let t = VerifiedTransaction {
            currency: "USD",
            ..tx(TransactionStatus::Success)
        };
        assert_eq!(
            interpret_verify(&attempt(PaymentStatus::Unknown), &t),
            VerifyOutcome::Mismatch(ReviewReason::CurrencyMismatch)
        );
    }

    #[test]
    fn currency_comparison_is_exact() {
        let t = VerifiedTransaction {
            currency: "ngn",
            ..tx(TransactionStatus::Success)
        };
        assert_eq!(
            interpret_verify(&attempt(PaymentStatus::Pending), &t),
            VerifyOutcome::Mismatch(ReviewReason::CurrencyMismatch)
        );
    }

    #[test]
    fn mismatch_order_is_reference_then_amount_then_currency() {
        let all_wrong = VerifiedTransaction {
            status: TransactionStatus::Success,
            reference: "pay-other",
            amount: 1,
            currency: "USD",
        };
        assert_eq!(
            interpret_verify(&attempt(PaymentStatus::Pending), &all_wrong),
            VerifyOutcome::Mismatch(ReviewReason::ReferenceMismatch)
        );

        let amount_and_currency_wrong = VerifiedTransaction {
            reference: "pay-test",
            ..all_wrong
        };
        assert_eq!(
            interpret_verify(&attempt(PaymentStatus::Pending), &amount_and_currency_wrong),
            VerifyOutcome::Mismatch(ReviewReason::AmountMismatch)
        );
    }

    #[test]
    fn success_on_a_failed_attempt_is_a_late_success() {
        assert_eq!(
            interpret_verify(
                &attempt(PaymentStatus::Failed),
                &tx(TransactionStatus::Success)
            ),
            VerifyOutcome::LateSuccess
        );
    }

    #[test]
    fn success_on_a_settled_attempt_changes_nothing() {
        assert_eq!(
            interpret_verify(
                &attempt(PaymentStatus::Success),
                &tx(TransactionStatus::Success)
            ),
            VerifyOutcome::NoChange(NoChangeReason::AlreadySettled)
        );
    }

    // --- interpret_verify: failure ------------------------------------------

    #[test]
    fn failed_or_reversed_marks_open_attempts_failed() {
        for tx_status in [TransactionStatus::Failed, TransactionStatus::Reversed] {
            for status in [PaymentStatus::Pending, PaymentStatus::Unknown] {
                assert_eq!(
                    interpret_verify(&attempt(status), &tx(tx_status)),
                    VerifyOutcome::MarkFailed
                );
            }
        }
    }

    #[test]
    fn failed_or_reversed_on_a_failed_attempt_changes_nothing() {
        for tx_status in [TransactionStatus::Failed, TransactionStatus::Reversed] {
            assert_eq!(
                interpret_verify(&attempt(PaymentStatus::Failed), &tx(tx_status)),
                VerifyOutcome::NoChange(NoChangeReason::AlreadyFailed)
            );
        }
    }

    #[test]
    fn failure_reported_after_success_is_flagged_but_changes_nothing() {
        for tx_status in [TransactionStatus::Failed, TransactionStatus::Reversed] {
            let outcome = interpret_verify(&attempt(PaymentStatus::Success), &tx(tx_status));
            assert_eq!(
                outcome,
                VerifyOutcome::NoChange(NoChangeReason::FailureReportedAfterSuccess)
            );
            assert!(matches!(
                outcome,
                VerifyOutcome::NoChange(r) if r.needs_attention()
            ));
        }
    }

    // --- interpret_verify: in progress and unrecognised ---------------------

    #[test]
    fn in_progress_statuses_change_nothing() {
        for tx_status in [
            TransactionStatus::Abandoned,
            TransactionStatus::Ongoing,
            TransactionStatus::Pending,
            TransactionStatus::Processing,
            TransactionStatus::Queued,
        ] {
            for status in [
                PaymentStatus::Pending,
                PaymentStatus::Unknown,
                PaymentStatus::Failed,
                PaymentStatus::Success,
            ] {
                assert_eq!(
                    interpret_verify(&attempt(status), &tx(tx_status)),
                    VerifyOutcome::NoChange(NoChangeReason::StillInProgress)
                );
            }
        }
    }

    #[test]
    fn an_unrecognised_status_changes_nothing_and_needs_attention() {
        let outcome = interpret_verify(
            &attempt(PaymentStatus::Pending),
            &tx(TransactionStatus::Unknown),
        );
        assert_eq!(
            outcome,
            VerifyOutcome::NoChange(NoChangeReason::UnrecognisedStatus)
        );
        assert!(matches!(outcome, VerifyOutcome::NoChange(r) if r.needs_attention()));
    }

    // --- interpret_not_found -------------------------------------------------

    #[test]
    fn not_found_unknown_older_than_grace_marks_failed() {
        let a = aged(PaymentStatus::Unknown, NOT_FOUND_GRACE_MINUTES + 5);
        assert_eq!(
            interpret_not_found(&a, Utc::now()),
            VerifyOutcome::MarkFailed
        );
    }

    #[test]
    fn not_found_unknown_younger_than_grace_waits() {
        let a = aged(PaymentStatus::Unknown, 2);
        assert_eq!(
            interpret_not_found(&a, Utc::now()),
            VerifyOutcome::NoChange(NoChangeReason::NotFoundYet)
        );
    }

    #[test]
    fn not_found_unknown_exactly_at_grace_marks_failed() {
        let now = Utc::now();
        let mut a = attempt(PaymentStatus::Unknown);
        a.created_at = now - Duration::minutes(NOT_FOUND_GRACE_MINUTES);
        assert_eq!(interpret_not_found(&a, now), VerifyOutcome::MarkFailed);
    }

    #[test]
    fn not_found_pending_waits_however_old() {
        let a = aged(PaymentStatus::Pending, 600);
        assert_eq!(
            interpret_not_found(&a, Utc::now()),
            VerifyOutcome::NoChange(NoChangeReason::NotFoundWhilePending)
        );
    }

    #[test]
    fn not_found_on_settled_attempts_changes_nothing() {
        assert_eq!(
            interpret_not_found(&aged(PaymentStatus::Failed, 600), Utc::now()),
            VerifyOutcome::NoChange(NoChangeReason::AlreadyFailed)
        );
        assert_eq!(
            interpret_not_found(&aged(PaymentStatus::Success, 600), Utc::now()),
            VerifyOutcome::NoChange(NoChangeReason::AlreadySettled)
        );
    }

    #[test]
    fn not_found_with_a_future_created_at_waits() {
        // Clock skew: created_at slightly ahead of now must not count as old.
        let mut a = attempt(PaymentStatus::Unknown);
        a.created_at = Utc::now() + Duration::minutes(1);
        assert_eq!(
            interpret_not_found(&a, Utc::now()),
            VerifyOutcome::NoChange(NoChangeReason::NotFoundYet)
        );
    }
}
