use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use super::model::{PaymentStatus, ReviewReason};
use super::service::record_review_reason;
use crate::crypto::Key;
use crate::error::AppError;
use crate::paystack::types::StorableAuthorization;
use crate::saved_authorizations::service::save_authorization;
use crate::subscription::service::SubscriptionService;
use crate::subscription::status::SubscriptionStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettleOutcome {
    Activated,                      // paid, card saved, subscription active
    ActivatedWithoutAuthorization,  // paid and active, but nothing chargeable saved
    AlreadySettled,                 // another call got there first
    PaidNotActivated(ReviewReason), // paid, recorded, subscription left alone
}

/// Settle a payment attempt after Paystack confirmed success with all four
/// matches (reference, amount, currency, status).
///
/// **Internal write. Does not check ownership and does not open or commit a
/// transaction.** The caller owns begin/commit, and this runs only after the
/// attempt has been confirmed paid. Same warning as `transition_attempt_status`.
pub async fn settle(
    conn: &mut PgConnection,
    attempt_id: Uuid,
    authorization: Option<&StorableAuthorization>,
    key: &Key,
    now: DateTime<Utc>,
) -> Result<SettleOutcome, AppError> {
    // 1. CLAIM the attempt: the gate that makes repeats and races safe.
    let claimed = sqlx::query!(
        r#"
        UPDATE payment_attempts
        SET status = 'success', updated_at = $2
        WHERE id = $1 AND status IN ('pending', 'unknown')
        "#,
        attempt_id,
        now,
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();

    if claimed == 0 {
        // Re-query to classify why nothing was claimed.
        let status: Option<PaymentStatus> = sqlx::query_scalar!(
            r#"SELECT status AS "status: PaymentStatus" FROM payment_attempts WHERE id = $1"#,
            attempt_id
        )
        .fetch_optional(&mut *conn)
        .await?;

        return match status {
            Some(PaymentStatus::Success) => Ok(SettleOutcome::AlreadySettled),
            Some(PaymentStatus::Failed) => Err(AppError::Conflict(format!(
                "payment attempt {attempt_id} is failed; should have gone to LateSuccess"
            ))),
            Some(PaymentStatus::Pending) | Some(PaymentStatus::Unknown) => Err(AppError::Internal(
                format!("payment attempt {attempt_id} still pending/unknown after a failed claim"),
            )),
            None => Err(AppError::NotFound(format!(
                "payment attempt {attempt_id} not found"
            ))),
        };
    }

    crate::invoices::mark_paid(&mut *conn, attempt_id, now).await?;
    // 2. SAVE the authorization. This happens before the subscription check on
    //    purpose: a paying customer's card is kept even if the subscription was
    //    canceled. Saved and AlreadySaved are both fine here.
    let no_authorization = authorization.is_none();
    if let Some(auth) = authorization {
        let _ = save_authorization(&mut *conn, attempt_id, auth, key).await?;
    }

    // 3. LOCK the subscription row and read its status.
    let subscription = sqlx::query!(
        r#"
        SELECT s.id, s.status AS "status: SubscriptionStatus"
        FROM payment_attempts pa
        JOIN subscriptions s ON s.id = pa.subscription_id
        WHERE pa.id = $1
        FOR UPDATE OF s
        "#,
        attempt_id,
    )
    .fetch_one(&mut *conn)
    .await?;

    // 4. BRANCH on the subscription status.
    if subscription.status != SubscriptionStatus::Pending {
        // First reason wins, so only the subscription reason is recorded.
        // A missing authorization is still visible in the log.
        record_review_reason(&mut *conn, attempt_id, ReviewReason::SubscriptionNotPending).await?;
        tracing::warn!(
            attempt_id = %attempt_id,
            subscription_id = %subscription.id,
            status = ?subscription.status,
            also_no_authorization = no_authorization,
            "paid attempt but subscription not pending; recorded review reason"
        );
        return Ok(SettleOutcome::PaidNotActivated(
            ReviewReason::SubscriptionNotPending,
        ));
    }

    SubscriptionService::activate_pending(&mut *conn, subscription.id, None, now).await?;

    // 5. FLAG a missing authorization (only reached after activation).
    if no_authorization {
        record_review_reason(
            &mut *conn,
            attempt_id,
            ReviewReason::NoReusableAuthorization,
        )
        .await?;
        tracing::error!(
            attempt_id = %attempt_id,
            subscription_id = %subscription.id,
            "activated without a reusable authorization; recorded review reason"
        );
        return Ok(SettleOutcome::ActivatedWithoutAuthorization);
    }

    Ok(SettleOutcome::Activated)
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;

    use super::*;
    use crate::saved_authorizations::service::fetch_by_attempt_id;
    use crate::test_support::{make_attempt, seed_pending_subscription};

    fn test_key() -> Key {
        Key::new(&[0x42; 32]).unwrap()
    }

    fn storable() -> StorableAuthorization {
        StorableAuthorization {
            code: "AUTH_settle_test".to_string(),
            last4: Some("4242".to_string()),
            brand: Some("visa".to_string()),
            exp_month: Some("12".to_string()),
            exp_year: Some("2030".to_string()),
        }
    }

    async fn sub_status(conn: &mut PgConnection, subscription_id: Uuid) -> SubscriptionStatus {
        sqlx::query_scalar!(
            r#"SELECT status AS "status: SubscriptionStatus" FROM subscriptions WHERE id = $1"#,
            subscription_id,
        )
        .fetch_one(conn)
        .await
        .unwrap()
    }

    async fn attempt_state(
        conn: &mut PgConnection,
        attempt_id: Uuid,
    ) -> (PaymentStatus, Option<ReviewReason>) {
        let row = sqlx::query!(
            r#"
            SELECT status AS "status: PaymentStatus",
                   review_reason AS "review_reason: ReviewReason"
            FROM payment_attempts
            WHERE id = $1
            "#,
            attempt_id,
        )
        .fetch_one(conn)
        .await
        .unwrap();
        (row.status, row.review_reason)
    }

    #[sqlx::test]
    async fn settle_happy_path(pool: PgPool) {
        let (subscription_id, _user_id) = seed_pending_subscription(&pool).await;
        let mut tx = pool.begin().await.unwrap();
        let attempt = make_attempt(&mut *tx, subscription_id).await;

        let outcome = settle(
            &mut *tx,
            attempt.id,
            Some(&storable()),
            &test_key(),
            Utc::now(),
        )
        .await
        .unwrap();
        assert_eq!(outcome, SettleOutcome::Activated);

        let (status, reason) = attempt_state(&mut *tx, attempt.id).await;
        assert_eq!(status, PaymentStatus::Success);
        assert_eq!(reason, None);

        let auth_row = fetch_by_attempt_id(&mut *tx, attempt.id).await.unwrap();
        assert!(auth_row.is_some(), "expected a saved authorization row");

        assert_eq!(
            sub_status(&mut *tx, subscription_id).await,
            SubscriptionStatus::Active
        );

        tx.commit().await.unwrap();
    }

    #[sqlx::test]
    async fn settle_twice_is_idempotent(pool: PgPool) {
        let (subscription_id, _user_id) = seed_pending_subscription(&pool).await;
        let mut tx = pool.begin().await.unwrap();
        let attempt = make_attempt(&mut *tx, subscription_id).await;

        let first = settle(
            &mut *tx,
            attempt.id,
            Some(&storable()),
            &test_key(),
            Utc::now(),
        )
        .await
        .unwrap();
        assert_eq!(first, SettleOutcome::Activated);

        let before = sqlx::query!(
            r#"
            SELECT period_number, current_period_start, current_period_end
            FROM subscriptions WHERE id = $1
            "#,
            subscription_id,
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();

        let second = settle(
            &mut *tx,
            attempt.id,
            Some(&storable()),
            &test_key(),
            Utc::now(),
        )
        .await
        .unwrap();
        assert_eq!(second, SettleOutcome::AlreadySettled);

        let auth_count = sqlx::query!(
            r#"SELECT COUNT(*) AS "count!" FROM saved_authorizations WHERE payment_attempt_id = $1"#,
            attempt.id,
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap()
        .count;
        assert_eq!(auth_count, 1, "authorization should not be saved twice");

        let after = sqlx::query!(
            r#"
            SELECT period_number, current_period_start, current_period_end
            FROM subscriptions WHERE id = $1
            "#,
            subscription_id,
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(after.period_number, before.period_number);
        assert_eq!(after.current_period_start, before.current_period_start);
        assert_eq!(after.current_period_end, before.current_period_end);

        tx.commit().await.unwrap();
    }

    #[sqlx::test]
    async fn settle_canceled_subscription_keeps_card(pool: PgPool) {
        let (subscription_id, _user_id) = seed_pending_subscription(&pool).await;
        let mut tx = pool.begin().await.unwrap();
        let attempt = make_attempt(&mut *tx, subscription_id).await;

        sqlx::query!(
            r#"UPDATE subscriptions SET status = 'canceled' WHERE id = $1"#,
            subscription_id,
        )
        .execute(&mut *tx)
        .await
        .unwrap();

        let outcome = settle(
            &mut *tx,
            attempt.id,
            Some(&storable()),
            &test_key(),
            Utc::now(),
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            SettleOutcome::PaidNotActivated(ReviewReason::SubscriptionNotPending)
        );

        let (status, reason) = attempt_state(&mut *tx, attempt.id).await;
        assert_eq!(status, PaymentStatus::Success);
        assert_eq!(reason, Some(ReviewReason::SubscriptionNotPending));

        let auth_row = fetch_by_attempt_id(&mut *tx, attempt.id).await.unwrap();
        assert!(
            auth_row.is_some(),
            "paid customer's authorization should be kept"
        );

        assert_eq!(
            sub_status(&mut *tx, subscription_id).await,
            SubscriptionStatus::Canceled
        );

        tx.commit().await.unwrap();
    }

    #[sqlx::test]
    async fn settle_without_authorization_activates_and_flags_review(pool: PgPool) {
        let (subscription_id, _user_id) = seed_pending_subscription(&pool).await;
        let mut tx = pool.begin().await.unwrap();
        let attempt = make_attempt(&mut *tx, subscription_id).await;

        let outcome = settle(&mut *tx, attempt.id, None, &test_key(), Utc::now())
            .await
            .unwrap();
        assert_eq!(outcome, SettleOutcome::ActivatedWithoutAuthorization);

        assert_eq!(
            sub_status(&mut *tx, subscription_id).await,
            SubscriptionStatus::Active
        );

        let auth_row = fetch_by_attempt_id(&mut *tx, attempt.id).await.unwrap();
        assert!(
            auth_row.is_none(),
            "no authorization should exist when none was provided"
        );

        let (status, reason) = attempt_state(&mut *tx, attempt.id).await;
        assert_eq!(status, PaymentStatus::Success);
        assert_eq!(reason, Some(ReviewReason::NoReusableAuthorization));

        tx.commit().await.unwrap();
    }

    #[sqlx::test]
    async fn settle_on_failed_attempt_is_a_conflict(pool: PgPool) {
        let (subscription_id, _user_id) = seed_pending_subscription(&pool).await;
        let mut tx = pool.begin().await.unwrap();
        let attempt = make_attempt(&mut *tx, subscription_id).await;

        sqlx::query!(
            r#"UPDATE payment_attempts SET status = 'failed' WHERE id = $1"#,
            attempt.id,
        )
        .execute(&mut *tx)
        .await
        .unwrap();

        let result = settle(
            &mut *tx,
            attempt.id,
            Some(&storable()),
            &test_key(),
            Utc::now(),
        )
        .await;
        assert!(matches!(result, Err(AppError::Conflict(_))));

        // Nothing was claimed, saved or activated.
        let (status, _) = attempt_state(&mut *tx, attempt.id).await;
        assert_eq!(status, PaymentStatus::Failed);
        assert!(
            fetch_by_attempt_id(&mut *tx, attempt.id)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            sub_status(&mut *tx, subscription_id).await,
            SubscriptionStatus::Pending
        );
    }

    #[sqlx::test]
    async fn settle_on_missing_attempt_is_not_found(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();

        let result = settle(
            &mut *tx,
            Uuid::now_v7(),
            Some(&storable()),
            &test_key(),
            Utc::now(),
        )
        .await;
        assert!(matches!(result, Err(AppError::NotFound(_))));
    }
}
