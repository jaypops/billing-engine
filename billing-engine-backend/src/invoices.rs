use axum::{Json, extract::State};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    auth::{extractor::AuthUser, owner_for},
    error::AppError,
    state::AppState,
};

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

#[derive(Serialize, ToSchema)]
pub struct InvoiceResponse {
    pub id: Uuid,
    pub number: String,
    pub subscription_id: Uuid,
    pub period_number: i32,
    pub amount: i64,
    pub currency: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub paid_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, ToSchema)]
pub struct ListInvoicesResponse {
    pub invoices: Vec<InvoiceResponse>,
}

/// `owner` is `None` for admins, who see every invoice.
async fn fetch_invoices(
    pool: &PgPool,
    owner: Option<Uuid>,
) -> Result<Vec<InvoiceResponse>, AppError> {
    let rows = sqlx::query!(
        r#"
        SELECT i.id, i.number, i.subscription_id, i.period_number, i.amount,
               i.currency, i.status, i.created_at, i.paid_at
          FROM invoices i
          JOIN subscriptions s ON s.id = i.subscription_id
          JOIN customers c ON c.id = s.customer_id
         WHERE ($1::uuid IS NULL OR c.user_id = $1)
         ORDER BY i.number DESC
        "#,
        owner,
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|r| InvoiceResponse {
            id: r.id,
            number: format!("INV-{:06}", r.number),
            subscription_id: r.subscription_id,
            period_number: r.period_number,
            amount: r.amount,
            currency: r.currency,
            status: r.status,
            created_at: r.created_at,
            paid_at: r.paid_at,
        })
        .collect())
}

#[utoipa::path(
    get,
    path = "/invoices",
    tag = "invoices",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = ListInvoicesResponse),
        (status = 401, description = "Unauthorized"),
    )
)]
pub async fn list_invoices(
    State(state): State<AppState>,
    AuthUser { user, .. }: AuthUser,
) -> Result<Json<ListInvoicesResponse>, AppError> {
    let invoices = fetch_invoices(&state.db, owner_for(&user)).await?;
    Ok(Json(ListInvoicesResponse { invoices }))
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

    #[sqlx::test]
    async fn users_only_see_their_own_invoices(pool: PgPool) {
        let (subscription_id, user_id) = seed_pending_subscription(&pool).await;
        let mut conn = pool.acquire().await.unwrap();
        make_attempt(&mut conn, subscription_id).await;

        let mine = fetch_invoices(&pool, Some(user_id)).await.unwrap();
        let theirs = fetch_invoices(&pool, Some(Uuid::now_v7())).await.unwrap();

        assert_eq!(mine.len(), 1);
        assert!(theirs.is_empty());
    }
}
