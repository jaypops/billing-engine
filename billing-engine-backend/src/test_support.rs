use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::payment_attempts::{model::PaymentAttempt, service::create_pending};

pub(crate) async fn seed_pending_subscription(pool: &PgPool) -> (Uuid, Uuid) {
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

pub(crate) fn new_reference() -> String {
    format!("ref-{}", Uuid::now_v7())
}

pub(crate) async fn make_attempt(conn: &mut PgConnection, subscription_id: Uuid) -> PaymentAttempt {
    create_pending(conn, subscription_id, None, &new_reference())
        .await
        .expect("attempt should be created")
}
