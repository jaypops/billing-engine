use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::AppError;

pub struct OpenInvoice {
    pub id: Uuid,
    pub amount: i64,
    pub currency: String,
}

/// Create the invoice for a period, or reuse it if it is still open.
pub async fn open_invoice(
    conn: &mut PgConnection,
    subscription_id: Uuid,
    period_number: i32,
    amount: i64,
    currency: &str,
) -> Result<OpenInvoice, AppError> {
    let row = sqlx::query!(
        r#"
        INSERT INTO invoices (id, subscription_id, period_number, amount, currency)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (subscription_id, period_number)
        DO UPDATE SET period_number = EXCLUDED.period_number
        RETURNING id AS "id!", amount AS "amount!", currency AS "currency!", status AS "status!"
        "#,
        Uuid::now_v7(),
        subscription_id,
        period_number,
        amount,
        currency,
    )
    .fetch_one(&mut *conn)
    .await?;

    if row.status != "open" {
        return Err(AppError::Conflict(format!(
            "invoice for this period is already {}",
            row.status
        )));
    }

    Ok(OpenInvoice {
        id: row.id,
        amount: row.amount,
        currency: row.currency,
    })
}

/// Mark the invoice behind a payment attempt as paid.
/// Attempts made before invoices existed have none, so nothing happens.
pub async fn mark_paid(
    conn: &mut PgConnection,
    attempt_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(), AppError> {
    sqlx::query!(
        r#"
        UPDATE invoices SET status = 'paid', paid_at = $2
        WHERE status = 'open'
          AND id = (SELECT invoice_id FROM payment_attempts WHERE id = $1)
        "#,
        attempt_id,
        now,
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;

    use super::*;
    use crate::crypto::Key;
    use crate::payment_attempts::settle::settle;
    use crate::test_support::{make_attempt, seed_pending_subscription};

    #[sqlx::test]
    async fn one_invoice_per_period(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.unwrap();

        let first = open_invoice(&mut conn, subscription_id, 1, 5000, "NGN")
            .await
            .unwrap();
        let again = open_invoice(&mut conn, subscription_id, 1, 9000, "NGN")
            .await
            .unwrap();

        assert_eq!(first.id, again.id);
        assert_eq!(again.amount, 5000, "the original amount stays");
    }

    #[sqlx::test]
    async fn settling_marks_the_invoice_paid(pool: PgPool) {
        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.unwrap();
        let attempt = make_attempt(&mut conn, subscription_id).await;
        let key = Key::new(&[0u8; 32]).unwrap();

        settle(&mut conn, attempt.id, None, &key, Utc::now())
            .await
            .unwrap();

        let status = sqlx::query_scalar!(r#"SELECT status FROM invoices"#)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "paid");
    }
}
