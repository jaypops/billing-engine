//! Verify a payment with Paystack and act on the answer.
//!
//! `verify_payment` is the whole flow. `apply_outcome` is its last step: it
//! turns a decision from `verify.rs` into database writes, each branch in its
//! own short transaction. No transaction or connection is ever held across the
//! Paystack call.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use super::model::{PaymentAttempt, PaymentStatus, ReviewReason};
use super::service::{fetch_attempt_by_reference, record_review_reason, transition_attempt_status};
use super::settle::{SettleOutcome, settle};
use super::verify::{
    NoChangeReason, VerifiedTransaction, VerifyOutcome, interpret_not_found, interpret_verify,
};
use crate::crypto::Key;
use crate::error::AppError;
use crate::paystack::client::PaystackClient;
use crate::paystack::error::PaystackError;
use crate::paystack::types::StorableAuthorization;

/// Coarse result for the HTTP layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyReport {
    /// Paid, and the subscription is now active.
    Activated,
    /// Already settled; nothing to do.
    AlreadyPaid,
    /// Paid and recorded, but the subscription was left alone (e.g. canceled).
    PaidNotActivated,
    /// The payment failed.
    Failed,
    /// Not decided yet; verify again later.
    StillPending,
    /// Needs a human: mismatch or late success. Never activated.
    UnderReview,
}

/// Perform the writes a decision calls for.
///
/// Internal: does no ownership check (the caller fetched the attempt through
/// the ownership join). Opens its own short transactions, so callers must not
/// hold one around this call.
pub async fn apply_outcome(
    pool: &PgPool,
    attempt: &PaymentAttempt,
    outcome: VerifyOutcome,
    authorization: Option<&StorableAuthorization>,
    key: &Key,
    now: DateTime<Utc>,
) -> Result<VerifyReport, AppError> {
    // No wildcard arm: a new VerifyOutcome variant must be handled here.
    match outcome {
        VerifyOutcome::Settle => {
            let mut tx = pool.begin().await?;
            // An error here drops `tx`, which rolls everything back and leaves
            // the attempt pending/unknown. Verifying again is safe.
            let settled = settle(&mut *tx, attempt.id, authorization, key, now).await?;
            tx.commit().await?;

            Ok(match settled {
                SettleOutcome::Activated | SettleOutcome::ActivatedWithoutAuthorization => {
                    VerifyReport::Activated
                }
                SettleOutcome::AlreadySettled => VerifyReport::AlreadyPaid,
                SettleOutcome::PaidNotActivated(_) => VerifyReport::PaidNotActivated,
            })
        }

        VerifyOutcome::MarkFailed => {
            let mut tx = pool.begin().await?;
            let _ = transition_attempt_status(&mut *tx, attempt.id, PaymentStatus::Failed).await?;
            tx.commit().await?;
            Ok(VerifyReport::Failed)
        }

        VerifyOutcome::Mismatch(reason) => {
            // Both writes in one transaction: never a status without its reason.
            let mut tx = pool.begin().await?;
            let _ = transition_attempt_status(&mut *tx, attempt.id, PaymentStatus::Unknown).await?;
            let _ = record_review_reason(&mut *tx, attempt.id, reason).await?;
            tx.commit().await?;

            tracing::error!(
                attempt_id = %attempt.id,
                reference = %attempt.reference,
                reason = ?reason,
                "paystack success did not match our attempt; moved to unknown, not activated"
            );
            Ok(VerifyReport::UnderReview)
        }

        VerifyOutcome::LateSuccess => {
            // `failed` is terminal: record the flag, leave the status alone.
            let mut conn = pool.acquire().await?;
            let _ = record_review_reason(
                &mut *conn,
                attempt.id,
                ReviewReason::LateSuccessAfterFailure,
            )
            .await?;

            tracing::error!(
                attempt_id = %attempt.id,
                reference = %attempt.reference,
                "paystack reports success for an attempt we marked failed; flagged for review"
            );
            Ok(VerifyReport::UnderReview)
        }

        VerifyOutcome::NoChange(why) => {
            if why.needs_attention() {
                tracing::error!(
                    attempt_id = %attempt.id,
                    reference = %attempt.reference,
                    reason = ?why,
                    "verify produced no change but needs attention"
                );
            }

            // Exhaustive on purpose, same as above.
            Ok(match why {
                NoChangeReason::AlreadySettled | NoChangeReason::FailureReportedAfterSuccess => {
                    VerifyReport::AlreadyPaid
                }
                NoChangeReason::AlreadyFailed => VerifyReport::Failed,
                NoChangeReason::StillInProgress
                | NoChangeReason::UnrecognisedStatus
                | NoChangeReason::NotFoundYet
                | NoChangeReason::NotFoundWhilePending => VerifyReport::StillPending,
            })
        }
    }
}

/// Verify a payment end to end.
///
/// 1. Fetch the attempt through the ownership join (404 if not yours).
/// 2. Short-circuit if already `success`. Not `failed`: a failed attempt can
///    still turn out to be a late success.
/// 3. Ask Paystack, holding no connection or transaction.
/// 4. Decide with the pure functions in `verify.rs`.
/// 5. Act with `apply_outcome`.
///
/// `owner` is `None` for admin and system callers.
pub async fn verify_payment(
    pool: &PgPool,
    paystack: &PaystackClient,
    key: &Key,
    reference: &str,
    owner: Option<Uuid>,
    now: DateTime<Utc>,
) -> Result<VerifyReport, AppError> {
    // a. Fetch, then return the connection to the pool before the HTTP call.
    let attempt = {
        let mut conn = pool.acquire().await?;
        fetch_attempt_by_reference(&mut *conn, reference, owner)
            .await?
            .ok_or_else(|| AppError::NotFound("payment not found".to_string()))?
    };

    // b. Already settled: no need to ask Paystack.
    if attempt.status == PaymentStatus::Success {
        return Ok(VerifyReport::AlreadyPaid);
    }

    // c. Call Paystack with nothing held.
    let response = paystack.verify_transaction(&attempt.reference).await;

    // d. Decide.
    let (outcome, storable) = match response {
        Ok(resp) => {
            let data = &resp;
            let verified = VerifiedTransaction {
                status: data.status,
                reference: &data.reference,
                amount: data.amount,
                currency: &data.currency,
            };
            let outcome = interpret_verify(&attempt, &verified);

            // Only a settle needs the card. If the payment succeeded but
            // nothing is storable, pass None: settle flags it.
            let storable = if outcome == VerifyOutcome::Settle {
                match data.storable_authorization() {
                    Ok(card) => Some(card),
                    Err(reason) => {
                        tracing::warn!(
                            attempt_id = %attempt.id,
                            ?reason,
                            "payment succeeded but no storable authorization; settle will flag it"
                        );
                        None
                    }
                }
            } else {
                None
            };
            (outcome, storable)
        }
        Err(err) if is_not_found(&err) => (interpret_not_found(&attempt, now), None),
        // Network error, 5xx, unparseable response: change nothing.
        Err(err) => return Err(err.into()),
    };

    // e. Act.
    apply_outcome(pool, &attempt, outcome, storable.as_ref(), key, now).await
}

/// True when Paystack answered 404: it does not know the reference.
fn is_not_found(err: &PaystackError) -> bool {
    // ADJUST to your PaystackError. This is the one place that knows how a
    // 404 is represented.
    matches!(err, PaystackError::NotFound { .. })
}
