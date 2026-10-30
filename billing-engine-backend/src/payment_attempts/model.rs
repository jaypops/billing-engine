use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::Type;
use uuid::Uuid;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PaymentAttempt {
    pub id: Uuid,
    pub subscription_id: Uuid,
    pub reference: String,
    pub amount: i64,
    pub currency: String,
    pub status: PaymentStatus,
    pub review_reason: Option<ReviewReason>,
    pub authorization_url: Option<String>,
    pub access_code: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    Pending,
    Success,
    Failed,
    Unknown,
}

impl PaymentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Success => "success",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }

    pub fn can_transition_to(&self, next: PaymentStatus) -> bool {
        use PaymentStatus::*;
        matches!(
            (self, next),
            (Pending, Success)
                | (Pending, Failed)
                | (Pending, Unknown)
                | (Unknown, Success)
                | (Unknown, Failed)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ReviewReason {
    AmountMismatch,
    CurrencyMismatch,
    ReferenceMismatch,
    SubscriptionNotPending,
    LateSuccessAfterFailure,
    NoReusableAuthorization,
}

impl ReviewReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AmountMismatch => "amount_mismatch",
            Self::CurrencyMismatch => "currency_mismatch",
            Self::ReferenceMismatch => "reference_mismatch",
            Self::SubscriptionNotPending => "subscription_not_pending",
            Self::LateSuccessAfterFailure => "late_success_after_failure",
            Self::NoReusableAuthorization => "no_reusable_authorization",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{PaymentStatus, ReviewReason};
    use crate::test_support::{make_attempt, seed_pending_subscription};
    use sqlx::PgPool;

    // --- PaymentStatus -----------------------------------------------------

    #[test]
    fn status_serde_and_as_str_agree_and_match_migration_check() {
        let allowed = ["pending", "success", "failed", "unknown"];
        for status in [
            PaymentStatus::Pending,
            PaymentStatus::Success,
            PaymentStatus::Failed,
            PaymentStatus::Unknown,
        ] {
            let json = serde_json::to_string(&status).expect("serialize status");
            assert_eq!(json, format!("\"{}\"", status.as_str()));
            assert!(
                allowed.contains(&status.as_str()),
                "{status:?} not in CHECK"
            );
        }
    }

    #[test]
    fn status_transitions_are_as_designed() {
        use PaymentStatus::*;

        assert!(Pending.can_transition_to(Success));
        assert!(Pending.can_transition_to(Failed));
        assert!(Pending.can_transition_to(Unknown));

        assert!(Unknown.can_transition_to(Success));
        assert!(Unknown.can_transition_to(Failed));
        assert!(!Unknown.can_transition_to(Unknown));

        for terminal in [Success, Failed] {
            for next in [Pending, Success, Failed, Unknown] {
                assert!(!terminal.can_transition_to(next));
            }
        }

        for from in [Pending, Unknown, Success, Failed] {
            assert!(!from.can_transition_to(Pending));
        }
    }

    // --- ReviewReason ------------------------------------------------------

    fn all_review_reasons() -> [ReviewReason; 6] {
        use ReviewReason::*;
        let _exhaustive = |r: ReviewReason| match r {
            AmountMismatch => (),
            CurrencyMismatch => (),
            ReferenceMismatch => (),
            SubscriptionNotPending => (),
            LateSuccessAfterFailure => (),
            NoReusableAuthorization => (),
        };
        [
            AmountMismatch,
            CurrencyMismatch,
            ReferenceMismatch,
            SubscriptionNotPending,
            LateSuccessAfterFailure,
            NoReusableAuthorization,
        ]
    }

    #[test]
    fn review_reason_serde_and_as_str_agree() {
        for reason in all_review_reasons() {
            let json = serde_json::to_string(&reason).expect("serialize reason");
            assert_eq!(json, format!("\"{}\"", reason.as_str()), "{reason:?}");
        }
    }

    #[test]
    fn review_reason_as_str_values_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for reason in all_review_reasons() {
            assert!(seen.insert(reason.as_str()), "duplicate as_str: {reason:?}");
        }
    }

    #[sqlx::test]
    async fn every_review_reason_variant_round_trips_through_db(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        for reason in all_review_reasons() {
            sqlx::query("UPDATE payment_attempts SET review_reason = $1 WHERE id = $2")
                .bind(reason.as_str())
                .bind(attempt.id)
                .execute(&mut *conn)
                .await
                .unwrap_or_else(|e| {
                    panic!("{reason:?} ({}) rejected by CHECK: {e}", reason.as_str())
                });

            let read_back: ReviewReason =
                sqlx::query_scalar("SELECT review_reason FROM payment_attempts WHERE id = $1")
                    .bind(attempt.id)
                    .fetch_one(&mut *conn)
                    .await
                    .expect("read back review_reason");
            assert_eq!(read_back, reason, "round trip mismatch for {reason:?}");
        }
    }

    #[sqlx::test]
    async fn nonsense_review_reason_is_rejected(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        let err = sqlx::query("UPDATE payment_attempts SET review_reason = $1 WHERE id = $2")
            .bind("not_a_real_reason")
            .bind(attempt.id)
            .execute(&mut *conn)
            .await
            .expect_err("nonsense reason accepted; CHECK constraint is missing or drifted");

        let db_err = err.as_database_error().expect("expected a database error");
        assert_eq!(
            db_err.code().as_deref(),
            Some("23514"),
            "expected CHECK violation, got: {db_err}"
        );
    }
}
