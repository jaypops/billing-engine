use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::error::AppError;
use crate::routes::plans::BillingInterval;

use super::model::Subscription;
use super::period::period_end;
use super::status::SubscriptionStatus;

pub struct SubscriptionService {
    pub pool: PgPool,
}

impl SubscriptionService {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn get(&self, id: Uuid, owner: Option<Uuid>) -> Result<Subscription, AppError> {
        Self::get_on(&self.pool, id, owner).await
    }

    pub async fn list(&self, owner: Option<Uuid>) -> Result<Vec<Subscription>, AppError> {
        let subs = sqlx::query_as!(
            Subscription,
            r#"
            SELECT s.id,
                   s.customer_id,
                   s.plan_id,
                   s.status AS "status: SubscriptionStatus",
                   s.billing_anchor,
                   s.period_number,
                   s.current_period_start,
                   s.current_period_end,
                   s.cancel_at_period_end,
                   s.trial_ends_at,
                   s.canceled_at,
                   s.created_at
              FROM subscriptions s
              JOIN customers c ON c.id = s.customer_id
             WHERE ($1::uuid IS NULL OR c.user_id = $1)
             ORDER BY s.created_at DESC
            "#,
            owner,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(subs)
    }

    pub async fn create(
        &self,
        customer_id: Uuid,
        plan_id: Uuid,
        owner: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> Result<Subscription, AppError> {
        let customer = sqlx::query!(
            r#"
            SELECT id, status
              FROM customers
             WHERE id = $1
               AND ($2::uuid IS NULL OR user_id = $2)
            "#,
            customer_id,
            owner,
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| AppError::NotFound("customer not found".into()))?;

        if customer.status != "active" {
            return Err(AppError::Validation("customer is not active".into()));
        }

        let plan = sqlx::query!(
            r#"
            SELECT id, status
              FROM plans
             WHERE id = $1
            "#,
            plan_id,
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| AppError::Validation("plan not found".into()))?;

        if plan.status != "active" {
            return Err(AppError::Validation("plan is not active".into()));
        }

        let id = Uuid::now_v7();
        let _ = now;

        let sub = sqlx::query_as!(
            Subscription,
            r#"
            INSERT INTO subscriptions (id, customer_id, plan_id, status)
            VALUES ($1, $2, $3, 'pending')
            RETURNING
                id,
                customer_id,
                plan_id,
                status AS "status: SubscriptionStatus",
                billing_anchor,
                period_number,
                current_period_start,
                current_period_end,
                cancel_at_period_end,
                trial_ends_at,
                canceled_at,
                created_at
            "#,
            id,
            customer_id,
            plan_id,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.is_unique_violation() => {
                AppError::Conflict("customer already has a live subscription to this plan".into())
            }
            other => AppError::from(other),
        })?;

        Ok(sub)
    }

    async fn get_on<'e, E>(
        executor: E,
        id: Uuid,
        owner: Option<Uuid>,
    ) -> Result<Subscription, AppError>
    where
        E: sqlx::Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query_as!(
            Subscription,
            r#"
            SELECT s.id,
                   s.customer_id,
                   s.plan_id,
                   s.status AS "status: SubscriptionStatus",
                   s.billing_anchor,
                   s.period_number,
                   s.current_period_start,
                   s.current_period_end,
                   s.cancel_at_period_end,
                   s.trial_ends_at,
                   s.canceled_at,
                   s.created_at
              FROM subscriptions s
              JOIN customers c ON c.id = s.customer_id
             WHERE s.id = $1
               AND ($2::uuid IS NULL OR c.user_id = $2)
            "#,
            id,
            owner,
        )
        .fetch_optional(executor)
        .await?
        .ok_or_else(|| AppError::NotFound("subscription not found".into()))
    }

    pub async fn activate_pending(
        conn: &mut PgConnection,
        id: Uuid,
        owner: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> Result<Subscription, AppError> {
        let pre = sqlx::query!(
            r#"
            SELECT s.status AS "status: SubscriptionStatus",
                   p.billing_interval AS "billing_interval: BillingInterval"
              FROM subscriptions s
              JOIN plans p ON p.id = s.plan_id
              JOIN customers c ON c.id = s.customer_id
             WHERE s.id = $1
               AND ($2::uuid IS NULL OR c.user_id = $2)
            "#,
            id,
            owner,
        )
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(|| AppError::NotFound("subscription not found".into()))?;

        match pre.status {
            SubscriptionStatus::Pending => { /* proceed */ }
            SubscriptionStatus::Active => {
                return Self::get_on(&mut *conn, id, owner).await;
            }
            other => {
                return Err(AppError::Conflict(format!(
                    "subscription {id} is {other:?}; activate_pending requires pending"
                )));
            }
        }

        let period_end = period_end(now, pre.billing_interval, 1).ok_or_else(|| {
            tracing::error!(%id, interval = ?pre.billing_interval,
                            "period_end overflow on activation");
            AppError::Internal("period_end overflow on activation".into())
        })?;

        let row = sqlx::query_as!(
            Subscription,
            r#"
            UPDATE subscriptions
               SET status = 'active',
                   billing_anchor = $2,
                   period_number = 1,
                   current_period_start = $2,
                   current_period_end = $3
             WHERE id = $1 AND status = 'pending'
            RETURNING
                id,
                customer_id,
                plan_id,
                status AS "status: SubscriptionStatus",
                billing_anchor,
                period_number,
                current_period_start,
                current_period_end,
                cancel_at_period_end,
                trial_ends_at,
                canceled_at,
                created_at
            "#,
            id,
            now,
            period_end,
        )
        .fetch_optional(&mut *conn)
        .await?;

        match row {
            Some(sub) => Ok(sub),
            None => {
                let status = sqlx::query_scalar!(
                    r#"SELECT status AS "status: SubscriptionStatus"
                         FROM subscriptions
                        WHERE id = $1"#,
                    id,
                )
                .fetch_optional(&mut *conn)
                .await?;

                match status {
                    Some(SubscriptionStatus::Active) => Self::get_on(&mut *conn, id, owner).await,
                    Some(s) => Err(AppError::Conflict(format!(
                        "subscription {id} is {s:?}; activate_pending requires pending"
                    ))),
                    None => Err(AppError::NotFound("subscription not found".into())),
                }
            }
        }
    }
}
