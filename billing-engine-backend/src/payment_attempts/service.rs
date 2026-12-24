use super::model::{PaymentAttempt, PaymentStatus, ReviewReason};
use crate::invoices::open_invoice;
use crate::{error::AppError, subscription::status::SubscriptionStatus};
use sqlx::PgConnection;
use uuid::Uuid;

const OPEN_ATTEMPT_CONSTRAINT: &str = "payment_attempts_one_open_per_subscription";
const REFERENCE_CONSTRAINT: &str = "payment_attempts_reference_key";

pub async fn create_pending(
    conn: &mut PgConnection,
    subscription_id: Uuid,
    owner: Option<Uuid>,
    reference: &str,
) -> Result<PaymentAttempt, AppError> {
    if reference.trim().is_empty() {
        return Err(AppError::Validation("reference must not be empty".into()));
    }

    let row = sqlx::query!(
        r#"
        SELECT s.status   AS "subscription_status: SubscriptionStatus",
               p.status   AS plan_status,
              p.amount_kobo AS plan_amount,
               p.currency AS plan_currency
          FROM subscriptions s
          JOIN plans        p ON p.id = s.plan_id
          JOIN customers    c ON c.id = s.customer_id
         WHERE s.id = $1
           AND ($2::uuid IS NULL OR c.user_id = $2)
        "#,
        subscription_id,
        owner,
    )
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| AppError::NotFound("subscription not found".into()))?;

    if row.subscription_status != SubscriptionStatus::Pending {
        return Err(AppError::Conflict(format!(
            "subscription {subscription_id} is {:?}; a first payment requires pending",
            row.subscription_status
        )));
    }

    if row.plan_status != "active" {
        return Err(AppError::Validation("plan is not active".into()));
    }

    let invoice = open_invoice(
        conn,
        subscription_id,
        1,
        row.plan_amount,
        &row.plan_currency,
    )
    .await?;

    sqlx::query_as!(
        PaymentAttempt,
        r#"
        INSERT INTO payment_attempts
            (id, subscription_id, reference, amount, currency, status, invoice_id)
        VALUES
            ($1, $2, $3, $4, $5, 'pending', $6)
        RETURNING
            id,
            subscription_id,
            reference,
            amount,
            currency,
            status AS "status: PaymentStatus",
            review_reason AS "review_reason: ReviewReason",
            authorization_url,
            access_code,
            created_at,
            updated_at
        "#,
        Uuid::now_v7(),
        subscription_id,
        reference,
        invoice.amount,
        invoice.currency,
        invoice.id,
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| {
        if let sqlx::Error::Database(db) = &e {
            if db.is_unique_violation() {
                match db.constraint() {
                    Some(OPEN_ATTEMPT_CONSTRAINT) => {
                        return AppError::Conflict(format!(
                            "a payment is already in progress for subscription {subscription_id}"
                        ));
                    }
                    Some(REFERENCE_CONSTRAINT) => {
                        tracing::error!(
                            %subscription_id,
                            reference,
                            "generated payment reference collided"
                        );
                        return AppError::Internal("payment reference collision".into());
                    }
                    _ => {}
                }
            }
        }
        AppError::from(e)
    })
}

/// Stores Paystack's checkout details on an attempt that is still pending.
/// Guarded update: if no row changed, re-query to tell "missing" from "moved on".
pub async fn record_checkout(
    conn: &mut PgConnection,
    id: Uuid,
    authorization_url: &str,
    access_code: &str,
) -> Result<PaymentAttempt, AppError> {
    let row = sqlx::query_as!(
        PaymentAttempt,
        r#"
        UPDATE payment_attempts
           SET authorization_url = $2,
               access_code = $3,
               updated_at = now()
         WHERE id = $1 AND status = 'pending'
        RETURNING
            id,
            subscription_id,
            reference,
            amount,
            currency,
            status AS "status: PaymentStatus",
            review_reason AS "review_reason: ReviewReason",
            authorization_url,
            access_code,
            created_at,
            updated_at
        "#,
        id,
        authorization_url,
        access_code,
    )
    .fetch_optional(&mut *conn)
    .await?;

    match row {
        Some(attempt) => Ok(attempt),
        None => {
            let status = sqlx::query_scalar!(
                r#"SELECT status AS "status: PaymentStatus"
                     FROM payment_attempts
                    WHERE id = $1"#,
                id,
            )
            .fetch_optional(&mut *conn)
            .await?;

            match status {
                Some(s) => Err(AppError::Conflict(format!(
                    "payment attempt {id} is {s:?}; recording a checkout requires pending"
                ))),
                None => Err(AppError::NotFound("payment attempt not found".into())),
            }
        }
    }
}

/// Returns the billing customer's email for a subscription.
/// Does no ownership check: only call it right after something that has
/// authorized the user, such as `create_pending` in the same transaction.
pub async fn fetch_customer_email(
    conn: &mut PgConnection,
    subscription_id: Uuid,
) -> Result<String, AppError> {
    let email: Option<String> = sqlx::query_scalar!(
        r#"SELECT c.email
           FROM subscriptions s
           JOIN customers c ON c.id = s.customer_id
           WHERE s.id = $1"#,
        subscription_id,
    )
    .fetch_optional(&mut *conn)
    .await?;

    email.ok_or_else(|| AppError::NotFound(format!("subscription {subscription_id} not found")))
}

async fn fetch_attempt(
    conn: &mut PgConnection,
    attempt_id: Uuid,
) -> Result<Option<PaymentAttempt>, AppError> {
    let row = sqlx::query_as!(
        PaymentAttempt,
        r#"SELECT id, subscription_id, reference,
                  status AS "status: PaymentStatus",
                  authorization_url, access_code,
                  amount, currency,
                  review_reason AS "review_reason: ReviewReason",
                  created_at, updated_at
           FROM payment_attempts
           WHERE id = $1"#,
        attempt_id,
    )
    .fetch_optional(&mut *conn)
    .await?;
    Ok(row)
}

/// Moves a payment attempt to `target` if `can_transition_to` allows it.
///
/// Idempotent: if the attempt is already in `target`, it is returned unchanged.
/// Takes a connection so the caller owns the transaction. It does no ownership
/// check, so user-facing handlers must authorize the user before calling it.
pub async fn transition_attempt_status(
    conn: &mut PgConnection,
    attempt_id: Uuid,
    target: PaymentStatus,
) -> Result<PaymentAttempt, AppError> {
    let current = fetch_attempt(conn, attempt_id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("payment attempt {attempt_id} not found")))?;

    if current.status == target {
        return Ok(current);
    }

    if !current.status.can_transition_to(target) {
        return Err(AppError::Conflict(format!(
            "cannot move payment attempt {attempt_id} from {} to {}",
            current.status.as_str(),
            target.as_str(),
        )));
    }

    let updated = sqlx::query_as!(
        PaymentAttempt,
        r#"UPDATE payment_attempts
           SET status = $2, updated_at = now()
           WHERE id = $1 AND status = $3
           RETURNING id, subscription_id, reference,
                     status AS "status: PaymentStatus",
                     authorization_url, access_code,
                     amount, currency,
                     review_reason AS "review_reason: ReviewReason",
                     created_at, updated_at"#,
        attempt_id,
        target.as_str(),
        current.status.as_str(),
    )
    .fetch_optional(&mut *conn)
    .await?;

    match updated {
        Some(row) => Ok(row),
        None => {
            let after = fetch_attempt(conn, attempt_id).await?.ok_or_else(|| {
                AppError::NotFound(format!("payment attempt {attempt_id} not found"))
            })?;
            if after.status == target {
                Ok(after)
            } else {
                Err(AppError::Conflict(format!(
                    "cannot move payment attempt {attempt_id} from {} to {}",
                    after.status.as_str(),
                    target.as_str(),
                )))
            }
        }
    }
}

/// Flags a payment attempt for manual review with the given reason.
///
/// First reason wins: the update only writes while `review_reason` is still
/// NULL. If the attempt already has a reason, this returns `Ok(())` without
/// writing, so repeated or concurrent verifies are safe. A different later
/// reason is logged as a warning and the stored one is kept.
///
/// Never changes `status`; moving the attempt is a separate step, so callers
/// can combine both in one transaction. Returns `NotFound` if the attempt does
/// not exist.
///
/// Takes a connection so the caller owns the transaction. It does no ownership
/// check, so user-facing handlers must authorize the user before calling it.
pub async fn record_review_reason(
    conn: &mut PgConnection,
    attempt_id: Uuid,
    reason: ReviewReason,
) -> Result<(), AppError> {
    let rows = sqlx::query!(
        r#"UPDATE payment_attempts
              SET review_reason = $2,
                  updated_at = now()
            WHERE id = $1
              AND review_reason IS NULL"#,
        attempt_id,
        reason.as_str(),
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();

    if rows == 1 {
        return Ok(());
    }

    match fetch_attempt(conn, attempt_id).await? {
        None => Err(AppError::NotFound(format!(
            "payment attempt {attempt_id} not found"
        ))),
        Some(attempt) => match attempt.review_reason {
            Some(existing) => {
                if existing != reason {
                    tracing::warn!(
                        %attempt_id,
                        existing = existing.as_str(),
                        incoming = reason.as_str(),
                        "review reason already set; keeping the first one",
                    );
                }
                Ok(())
            }
            None => Err(AppError::Internal(format!(
                "failed to record review reason on payment attempt {attempt_id}: \
                 update matched no rows but reason is still unset"
            ))),
        },
    }
}

pub async fn fetch_attempt_by_reference(
    conn: &mut PgConnection,
    reference: &str,
    owner: Option<Uuid>,
) -> Result<Option<PaymentAttempt>, AppError> {
    let row = sqlx::query_as!(
        PaymentAttempt,
        r#"
       SELECT pa.id, pa.subscription_id, pa.reference,
              pa.status AS "status: PaymentStatus",
              pa.authorization_url, pa.access_code,
              review_reason AS "review_reason: ReviewReason",
              pa.amount, pa.currency,
              pa.created_at, pa.updated_at
         FROM payment_attempts pa
         JOIN subscriptions s ON s.id = pa.subscription_id
         JOIN customers c ON c.id = s.customer_id
        WHERE pa.reference = $1
          AND ($2::uuid IS NULL OR c.user_id = $2)
        "#,
        reference,
        owner,
    )
    .fetch_optional(&mut *conn)
    .await?;

    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::PgPool;

    /// Returns (subscription_id, owner user_id).
    async fn seed_pending_subscription(pool: &PgPool) -> (Uuid, Uuid) {
        let user_id = Uuid::now_v7();
        sqlx::query!(
            r#"INSERT INTO users (id, email, password_hash)
               VALUES ($1, $2, $3)"#,
            user_id,
            format!("user-{user_id}@example.com"),
            "placeholder-hash",
        )
        .execute(pool)
        .await
        .expect("insert user");

        let customer_id = Uuid::now_v7();
        sqlx::query!(
            r#"INSERT INTO customers (id, user_id, name, email, paystack_customer_code)
       VALUES ($1, $2, $3, $4, $5)"#,
            customer_id,
            user_id,
            "Test Customer",
            format!("customer-{customer_id}@example.com"),
            format!("cus_{customer_id}"),
        )
        .execute(pool)
        .await
        .expect("insert customer");

        let plan_id = Uuid::now_v7();
        sqlx::query!(
            r#"INSERT INTO plans (id, name, amount_kobo, currency, billing_interval, status)
               VALUES ($1, $2, $3, 'NGN', 'monthly', 'active')"#,
            plan_id,
            "test plan",
            1000_i64,
        )
        .execute(pool)
        .await
        .expect("insert plan");

        let subscription_id = Uuid::now_v7();
        sqlx::query!(
            r#"INSERT INTO subscriptions (id, customer_id, plan_id, status)
               VALUES ($1, $2, $3, 'pending')"#,
            subscription_id,
            customer_id,
            plan_id,
        )
        .execute(pool)
        .await
        .expect("insert subscription");

        (subscription_id, user_id)
    }

    fn new_reference() -> String {
        format!("ref-{}", Uuid::now_v7())
    }

    async fn make_attempt(conn: &mut PgConnection, subscription_id: Uuid) -> PaymentAttempt {
        create_pending(conn, subscription_id, None, &new_reference())
            .await
            .expect("attempt should be created")
    }

    #[sqlx::test]
    async fn creates_pending_attempt_with_plan_price(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");

        let attempt = make_attempt(&mut conn, subscription_id).await;

        assert_eq!(attempt.subscription_id, subscription_id);
        assert_eq!(attempt.status, PaymentStatus::Pending);
        assert_eq!(attempt.amount, 1000);
        assert_eq!(attempt.currency, "NGN");
        assert!(attempt.authorization_url.is_none());
        assert!(attempt.access_code.is_none());
    }

    #[sqlx::test]
    async fn second_pending_attempt_conflicts_and_leaves_first_intact(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");

        let first_reference = new_reference();
        let first = create_pending(&mut conn, subscription_id, None, &first_reference)
            .await
            .expect("first pending attempt should succeed");

        let err = create_pending(&mut conn, subscription_id, None, &new_reference())
            .await
            .expect_err("second pending attempt should be rejected");

        let msg = match err {
            AppError::Conflict(msg) => msg,
            other => panic!("expected Conflict, got {other:?}"),
        };
        assert!(
            msg.contains("a payment is already in progress"),
            "unexpected conflict message: {msg}"
        );
        assert!(
            msg.contains(&subscription_id.to_string()),
            "conflict message should name the subscription: {msg}"
        );

        let pending_count: i64 = sqlx::query_scalar!(
            r#"SELECT COUNT(*) AS "count!" FROM payment_attempts
               WHERE subscription_id = $1 AND status = 'pending'"#,
            subscription_id,
        )
        .fetch_one(&pool)
        .await
        .expect("count pending attempts");
        assert_eq!(pending_count, 1, "exactly one pending attempt should exist");

        let surviving = sqlx::query!(
            r#"SELECT id, reference FROM payment_attempts
               WHERE subscription_id = $1 AND status = 'pending'"#,
            subscription_id,
        )
        .fetch_one(&pool)
        .await
        .expect("fetch surviving attempt");
        assert_eq!(surviving.id, first.id, "the surviving row is the first one");
        assert_eq!(surviving.reference, first_reference);
    }

    #[sqlx::test]
    async fn unknown_attempt_also_blocks(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");

        make_attempt(&mut conn, subscription_id).await;

        sqlx::query!(
            r#"UPDATE payment_attempts SET status = 'unknown'
               WHERE subscription_id = $1"#,
            subscription_id,
        )
        .execute(&pool)
        .await
        .expect("mark attempt unknown");

        let err = create_pending(&mut conn, subscription_id, None, &new_reference())
            .await
            .expect_err("unknown attempt should still block");

        match err {
            AppError::Conflict(msg) => assert!(
                msg.contains("a payment is already in progress"),
                "unexpected conflict message: {msg}"
            ),
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[sqlx::test]
    async fn settled_attempt_does_not_block(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");

        make_attempt(&mut conn, subscription_id).await;

        sqlx::query!(
            r#"UPDATE payment_attempts SET status = 'failed'
               WHERE subscription_id = $1"#,
            subscription_id,
        )
        .execute(&pool)
        .await
        .expect("mark attempt failed");

        create_pending(&mut conn, subscription_id, None, &new_reference())
            .await
            .expect("a settled attempt should not block a new one");
    }

    #[sqlx::test]
    async fn someone_elses_subscription_is_not_found(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");

        let stranger = Uuid::now_v7();
        let err = create_pending(&mut conn, subscription_id, Some(stranger), &new_reference())
            .await
            .expect_err("a stranger must not create an attempt");

        assert!(matches!(err, AppError::NotFound(_)), "got {err:?}");
    }

    #[sqlx::test]
    async fn real_owner_can_create_attempt(pool: PgPool) {
        let (subscription_id, user_id) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");

        create_pending(&mut conn, subscription_id, Some(user_id), &new_reference())
            .await
            .expect("the owner should be allowed");
    }

    #[sqlx::test]
    async fn non_pending_subscription_conflicts(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");

        sqlx::query!(
            r#"UPDATE subscriptions SET status = 'canceled' WHERE id = $1"#,
            subscription_id,
        )
        .execute(&pool)
        .await
        .expect("cancel subscription");

        let err = create_pending(&mut conn, subscription_id, None, &new_reference())
            .await
            .expect_err("a canceled subscription cannot take a first payment");

        match err {
            AppError::Conflict(msg) => assert!(
                msg.contains("requires pending"),
                "unexpected conflict message: {msg}"
            ),
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[sqlx::test]
    async fn archived_plan_is_rejected(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");

        sqlx::query!(
            r#"UPDATE plans SET status = 'archived'
                WHERE id = (SELECT plan_id FROM subscriptions WHERE id = $1)"#,
            subscription_id,
        )
        .execute(&pool)
        .await
        .expect("archive plan");

        let err = create_pending(&mut conn, subscription_id, None, &new_reference())
            .await
            .expect_err("an archived plan cannot be paid for");

        assert!(matches!(err, AppError::Validation(_)), "got {err:?}");
    }

    #[sqlx::test]
    async fn empty_reference_is_rejected(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");

        let err = create_pending(&mut conn, subscription_id, None, "   ")
            .await
            .expect_err("blank reference must be rejected");

        assert!(matches!(err, AppError::Validation(_)), "got {err:?}");
    }

    #[sqlx::test]
    async fn record_checkout_stores_url_and_code(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        let updated = record_checkout(
            &mut conn,
            attempt.id,
            "https://checkout.example/abc",
            "access_abc",
        )
        .await
        .expect("pending attempt accepts checkout details");

        assert_eq!(updated.id, attempt.id);
        assert_eq!(updated.status, PaymentStatus::Pending);
        assert_eq!(
            updated.authorization_url.as_deref(),
            Some("https://checkout.example/abc")
        );
        assert_eq!(updated.access_code.as_deref(), Some("access_abc"));
    }

    #[sqlx::test]
    async fn record_checkout_on_settled_attempt_conflicts(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        sqlx::query!(
            r#"UPDATE payment_attempts SET status = 'failed' WHERE id = $1"#,
            attempt.id,
        )
        .execute(&pool)
        .await
        .expect("mark attempt failed");

        let err = record_checkout(&mut conn, attempt.id, "https://x.example", "code")
            .await
            .expect_err("a failed attempt must not be edited");

        assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");
    }

    #[sqlx::test]
    async fn record_checkout_unknown_id_is_not_found(pool: PgPool) {
        let mut conn = pool.acquire().await.expect("acquire connection");

        let err = record_checkout(&mut conn, Uuid::now_v7(), "https://x.example", "code")
            .await
            .expect_err("no such attempt");

        assert!(matches!(err, AppError::NotFound(_)), "got {err:?}");
    }

    #[sqlx::test]
    async fn pending_to_failed_succeeds(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        let row = transition_attempt_status(&mut conn, attempt.id, PaymentStatus::Failed)
            .await
            .expect("pending -> failed should succeed");

        assert_eq!(row.status, PaymentStatus::Failed);
        assert_eq!(row.id, attempt.id);
    }

    #[sqlx::test]
    async fn pending_to_unknown_succeeds(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        let row = transition_attempt_status(&mut conn, attempt.id, PaymentStatus::Unknown)
            .await
            .expect("pending -> unknown should succeed");

        assert_eq!(row.status, PaymentStatus::Unknown);
    }

    #[sqlx::test]
    async fn repeat_transition_returns_same_row_without_writing(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        let first = transition_attempt_status(&mut conn, attempt.id, PaymentStatus::Failed)
            .await
            .expect("first transition");
        let second = transition_attempt_status(&mut conn, attempt.id, PaymentStatus::Failed)
            .await
            .expect("idempotent repeat");

        assert_eq!(first.id, second.id);
        assert_eq!(second.status, PaymentStatus::Failed);
        assert_eq!(
            first.updated_at, second.updated_at,
            "a repeat must not write"
        );
    }

    #[sqlx::test]
    async fn failed_cannot_move_to_success(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        transition_attempt_status(&mut conn, attempt.id, PaymentStatus::Failed)
            .await
            .expect("pending -> failed");

        let err = transition_attempt_status(&mut conn, attempt.id, PaymentStatus::Success)
            .await
            .expect_err("failed -> success should be rejected");

        match err {
            AppError::Conflict(msg) => assert!(
                msg.contains("cannot move payment attempt"),
                "unexpected conflict message: {msg}"
            ),
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[sqlx::test]
    async fn success_cannot_move_to_failed(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        transition_attempt_status(&mut conn, attempt.id, PaymentStatus::Success)
            .await
            .expect("pending -> success");

        let err = transition_attempt_status(&mut conn, attempt.id, PaymentStatus::Failed)
            .await
            .expect_err("success -> failed should be rejected");

        match err {
            AppError::Conflict(msg) => assert!(
                msg.contains("cannot move payment attempt"),
                "unexpected conflict message: {msg}"
            ),
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[sqlx::test]
    async fn unknown_to_success_succeeds(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        transition_attempt_status(&mut conn, attempt.id, PaymentStatus::Unknown)
            .await
            .expect("pending -> unknown");

        let row = transition_attempt_status(&mut conn, attempt.id, PaymentStatus::Success)
            .await
            .expect("unknown -> success");

        assert_eq!(row.status, PaymentStatus::Success);
    }

    #[sqlx::test]
    async fn unknown_to_failed_succeeds(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        transition_attempt_status(&mut conn, attempt.id, PaymentStatus::Unknown)
            .await
            .expect("pending -> unknown");

        let row = transition_attempt_status(&mut conn, attempt.id, PaymentStatus::Failed)
            .await
            .expect("unknown -> failed");

        assert_eq!(row.status, PaymentStatus::Failed);
    }

    #[sqlx::test]
    async fn unknown_id_returns_not_found(pool: PgPool) {
        let mut conn = pool.acquire().await.expect("acquire connection");
        let missing = Uuid::now_v7();

        let err = transition_attempt_status(&mut conn, missing, PaymentStatus::Failed)
            .await
            .expect_err("missing attempt should be NotFound");

        match err {
            AppError::NotFound(msg) => assert!(
                msg.contains(&missing.to_string()),
                "not-found message should name the id: {msg}"
            ),
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[sqlx::test]
    async fn transition_preserves_other_fields(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        record_checkout(
            &mut conn,
            attempt.id,
            "https://checkout.paystack.com/abc123",
            "access-code-xyz",
        )
        .await
        .expect("record checkout");

        let after = transition_attempt_status(&mut conn, attempt.id, PaymentStatus::Unknown)
            .await
            .expect("pending -> unknown");

        assert_eq!(
            after.authorization_url.as_deref(),
            Some("https://checkout.paystack.com/abc123")
        );
        assert_eq!(after.access_code.as_deref(), Some("access-code-xyz"));
        assert_eq!(after.amount, attempt.amount);
        assert_eq!(after.currency, attempt.currency);
        assert_eq!(after.reference, attempt.reference);
        assert_eq!(after.subscription_id, attempt.subscription_id);
    }
    #[sqlx::test]
    async fn fetch_customer_email_returns_the_customers_address(pool: PgPool) {
        let (subscription_id, user_id) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");

        let email = fetch_customer_email(&mut conn, subscription_id)
            .await
            .expect("email should be found");

        let customer_email =
            sqlx::query_scalar!(r#"SELECT email FROM customers WHERE user_id = $1"#, user_id,)
                .fetch_one(&pool)
                .await
                .expect("fetch customer email");
        let user_email = sqlx::query_scalar!(r#"SELECT email FROM users WHERE id = $1"#, user_id,)
            .fetch_one(&pool)
            .await
            .expect("fetch user email");

        assert_eq!(email, customer_email);
        assert_ne!(
            email, user_email,
            "must be the customer's address, not the user's"
        );
    }

    #[sqlx::test]
    async fn fetch_customer_email_works_without_a_linked_user(pool: PgPool) {
        let (subscription_id, user_id) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");

        sqlx::query!(
            r#"UPDATE customers SET user_id = NULL WHERE user_id = $1"#,
            user_id,
        )
        .execute(&pool)
        .await
        .expect("detach customer from user");

        let email = fetch_customer_email(&mut conn, subscription_id)
            .await
            .expect("a customer without a user still has an email");

        assert!(email.ends_with("@example.com"));
    }

    #[sqlx::test]
    async fn fetch_customer_email_missing_subscription_is_not_found(pool: PgPool) {
        let mut conn = pool.acquire().await.expect("acquire connection");
        let missing = Uuid::now_v7();

        let err = fetch_customer_email(&mut conn, missing)
            .await
            .expect_err("missing subscription should be NotFound");

        match err {
            AppError::NotFound(msg) => assert!(
                msg.contains(&missing.to_string()),
                "not-found message should name the id: {msg}"
            ),
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[sqlx::test]
    async fn reused_reference_is_an_internal_error(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let reference = new_reference();

        create_pending(&mut conn, subscription_id, None, &reference)
            .await
            .expect("first attempt");

        // Settle it so the one-open-attempt index doesn't fire first.
        sqlx::query!(
            r#"UPDATE payment_attempts SET status = 'failed' WHERE subscription_id = $1"#,
            subscription_id,
        )
        .execute(&pool)
        .await
        .expect("mark attempt failed");

        let err = create_pending(&mut conn, subscription_id, None, &reference)
            .await
            .expect_err("a reused reference must be rejected");

        assert!(
            matches!(err, AppError::Internal(_)),
            "expected the reference-collision branch, got {err:?}"
        );
    }

    #[sqlx::test]
    async fn concurrent_attempts_only_one_wins(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn_a = pool.acquire().await.expect("acquire connection a");
        let mut conn_b = pool.acquire().await.expect("acquire connection b");
        let reference_a = new_reference();
        let reference_b = new_reference();

        let (a, b) = tokio::join!(
            create_pending(&mut conn_a, subscription_id, None, &reference_a),
            create_pending(&mut conn_b, subscription_id, None, &reference_b),
        );

        let results = [a, b];
        let winners = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(winners, 1, "exactly one attempt must succeed: {results:?}");

        let loser = results
            .into_iter()
            .find_map(|r| r.err())
            .expect("one attempt must fail");
        match loser {
            AppError::Conflict(msg) => assert!(
                msg.contains("a payment is already in progress"),
                "unexpected conflict message: {msg}"
            ),
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[sqlx::test]
    async fn fetch_by_reference_owner_gets_attempt(pool: PgPool) {
        let (subscription_id, user_id) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        let got = fetch_attempt_by_reference(&mut conn, &attempt.reference, Some(user_id))
            .await
            .expect("query should succeed")
            .expect("owner should see the attempt");

        assert_eq!(got.id, attempt.id);
        assert_eq!(got.reference, attempt.reference);
        assert_eq!(got.subscription_id, subscription_id);
        assert_eq!(got.amount, attempt.amount);
        assert_eq!(got.currency, attempt.currency);
        assert_eq!(got.status, PaymentStatus::Pending);
    }

    #[sqlx::test]
    async fn fetch_by_reference_other_user_gets_none(pool: PgPool) {
        // User A's attempt.
        let (subscription_a, user_a) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt_a = make_attempt(&mut conn, subscription_a).await;

        // User B, with their own customer + subscription + attempt, so a None
        // result proves the ownership filter discriminated — not just that B
        // had no rows.
        let (subscription_b, user_b) = seed_pending_subscription(&pool).await;
        let _attempt_b = make_attempt(&mut conn, subscription_b).await;

        let result = fetch_attempt_by_reference(&mut conn, &attempt_a.reference, Some(user_b))
            .await
            .expect("query should succeed");

        assert!(
            result.is_none(),
            "user {user_b} must not see user {user_a}'s attempt (user_b has their own: {subscription_b})"
        );
    }

    #[sqlx::test]
    async fn fetch_by_reference_none_owner_gets_attempt(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        let got = fetch_attempt_by_reference(&mut conn, &attempt.reference, None)
            .await
            .expect("query should succeed")
            .expect("None owner (admin/webhook path) should see the attempt");

        assert_eq!(got.id, attempt.id);
        assert_eq!(got.reference, attempt.reference);
        assert_eq!(got.subscription_id, subscription_id);
        assert_eq!(got.amount, attempt.amount);
        assert_eq!(got.currency, attempt.currency);
        assert_eq!(got.status, PaymentStatus::Pending);
    }

    #[sqlx::test]
    async fn fetch_by_reference_unknown_returns_none_for_any_owner(pool: PgPool) {
        let (_, user_id) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let missing = new_reference();

        let as_owner = fetch_attempt_by_reference(&mut conn, &missing, Some(user_id))
            .await
            .expect("query should succeed");
        assert!(
            as_owner.is_none(),
            "unknown reference must be None for Some(owner)"
        );

        let as_admin = fetch_attempt_by_reference(&mut conn, &missing, None)
            .await
            .expect("query should succeed");
        assert!(
            as_admin.is_none(),
            "unknown reference must be None for None owner"
        );
    }
    #[sqlx::test]
    async fn record_review_reason_sets_reason_and_bumps_updated_at(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        // updated_at is set on insert, so give the clock a moment to move.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;

        record_review_reason(&mut conn, attempt.id, ReviewReason::AmountMismatch)
            .await
            .expect("first reason should be recorded");

        let stored = sqlx::query!(
            r#"SELECT review_reason AS "review_reason: ReviewReason",
                      updated_at
                 FROM payment_attempts
                WHERE id = $1"#,
            attempt.id,
        )
        .fetch_one(&pool)
        .await
        .expect("fetch stored attempt");

        assert_eq!(stored.review_reason, Some(ReviewReason::AmountMismatch));
        assert!(
            stored.updated_at > attempt.updated_at,
            "updated_at should advance: {} -> {}",
            attempt.updated_at,
            stored.updated_at,
        );
    }

    #[sqlx::test]
    async fn record_review_reason_is_first_reason_wins(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        record_review_reason(&mut conn, attempt.id, ReviewReason::AmountMismatch)
            .await
            .expect("first reason");
        let after_first = sqlx::query!(
            r#"SELECT review_reason AS "review_reason: ReviewReason", updated_at
                 FROM payment_attempts WHERE id = $1"#,
            attempt.id,
        )
        .fetch_one(&pool)
        .await
        .expect("fetch after first");

        record_review_reason(&mut conn, attempt.id, ReviewReason::CurrencyMismatch)
            .await
            .expect("second reason must still return Ok");

        let after_second = sqlx::query!(
            r#"SELECT review_reason AS "review_reason: ReviewReason", updated_at
                 FROM payment_attempts WHERE id = $1"#,
            attempt.id,
        )
        .fetch_one(&pool)
        .await
        .expect("fetch after second");

        assert_eq!(
            after_second.review_reason,
            Some(ReviewReason::AmountMismatch),
            "the first reason must survive",
        );
        assert_eq!(
            after_second.updated_at, after_first.updated_at,
            "a losing second call must not write",
        );
    }

    #[sqlx::test]
    async fn record_review_reason_same_reason_twice_is_ok_noop(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        record_review_reason(&mut conn, attempt.id, ReviewReason::ReferenceMismatch)
            .await
            .expect("first call");
        let after_first = sqlx::query!(
            r#"SELECT review_reason AS "review_reason: ReviewReason", updated_at
                 FROM payment_attempts WHERE id = $1"#,
            attempt.id,
        )
        .fetch_one(&pool)
        .await
        .expect("fetch after first");

        record_review_reason(&mut conn, attempt.id, ReviewReason::ReferenceMismatch)
            .await
            .expect("repeat with same reason must be Ok");

        let after_second = sqlx::query!(
            r#"SELECT review_reason AS "review_reason: ReviewReason", updated_at
                 FROM payment_attempts WHERE id = $1"#,
            attempt.id,
        )
        .fetch_one(&pool)
        .await
        .expect("fetch after second");

        assert_eq!(
            after_second.review_reason,
            Some(ReviewReason::ReferenceMismatch)
        );
        assert_eq!(
            after_second.updated_at, after_first.updated_at,
            "repeat must not write",
        );
    }

    #[sqlx::test]
    async fn record_review_reason_missing_id_is_not_found(pool: PgPool) {
        let mut conn = pool.acquire().await.expect("acquire connection");
        let missing = Uuid::now_v7();

        let err = record_review_reason(&mut conn, missing, ReviewReason::AmountMismatch)
            .await
            .expect_err("missing attempt should be NotFound");

        match err {
            AppError::NotFound(msg) => assert!(
                msg.contains(&missing.to_string()),
                "not-found message should name the id: {msg}",
            ),
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[sqlx::test]
    async fn record_review_reason_does_not_touch_status(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire connection");
        let attempt = make_attempt(&mut conn, subscription_id).await;

        // Move out of pending first — that's where this will really be used.
        transition_attempt_status(&mut conn, attempt.id, PaymentStatus::Unknown)
            .await
            .expect("pending -> unknown");

        record_review_reason(&mut conn, attempt.id, ReviewReason::LateSuccessAfterFailure)
            .await
            .expect("record reason on an unknown attempt");

        let status: PaymentStatus = sqlx::query_scalar!(
            r#"SELECT status AS "status: PaymentStatus"
                 FROM payment_attempts WHERE id = $1"#,
            attempt.id,
        )
        .fetch_one(&pool)
        .await
        .expect("fetch status");

        assert_eq!(
            status,
            PaymentStatus::Unknown,
            "recording a reason must not move status",
        );
    }
}
