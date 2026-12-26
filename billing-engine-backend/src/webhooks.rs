use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use chrono::Utc;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{
    error::AppError,
    jobs,
    payment_attempts::orchestrate::{VerifyReport, verify_payment},
    paystack::signature,
    state::AppState,
};

#[utoipa::path(
    post,
    path = "/webhooks/paystack",
    tag = "webhooks",
    request_body(content = String, content_type = "application/json"),
    responses(
        (status = 200, description = "Event saved"),
        (status = 400, description = "Not a Paystack event"),
        (status = 401, description = "Bad signature"),
    )
)]
pub async fn paystack(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, AppError> {
    let header = headers
        .get("paystack-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();

    let secret = &state.config.paystack_webhook_secret;
    if !signature::verify(secret, header, &body, Utc::now().timestamp()) {
        return Err(AppError::Unauthorized("invalid signature".into()));
    }

    let invalid = || AppError::Validation("invalid event".into());
    let text = std::str::from_utf8(&body).map_err(|_| invalid())?;
    let json: Value = serde_json::from_str(text).map_err(|_| invalid())?;
    let event_type = json["event"].as_str().ok_or_else(invalid)?;

    // The event and its job are saved together, or neither is.
    let mut tx = state.db.begin().await?;
    if let Some(id) = store(&mut tx, event_type, text).await? {
        jobs::enqueue(&mut tx, jobs::PROCESS_WEBHOOK, &id.to_string(), Utc::now()).await?;
    }
    tx.commit().await?;

    Ok(StatusCode::OK)
}

/// Run by the job queue. An error makes the job retry.
pub async fn process_event(state: &AppState, id: Uuid) -> Result<(), AppError> {
    let event = sqlx::query!(
        "SELECT event_type, body, processed_at FROM webhook_events WHERE id = $1",
        id
    )
    .fetch_one(&state.db)
    .await?;

    if event.processed_at.is_some() {
        return Ok(());
    }

    let json: Value =
        serde_json::from_str(&event.body).map_err(|e| AppError::Internal(e.to_string()))?;

    if let Some(reference) = charge_reference(&event.event_type, &json) {
        process_charge(state, reference).await?;
    }
    mark_processed(&state.db, id).await
}

/// The payment reference, if this is an event we act on.
fn charge_reference<'a>(event_type: &str, json: &'a Value) -> Option<&'a str> {
    if event_type != "charge.success" {
        return None;
    }
    json["data"]["reference"].as_str()
}

async fn process_charge(state: &AppState, reference: &str) -> Result<(), AppError> {
    let result = verify_payment(
        &state.db,
        &state.paystack,
        &state.config.encryption_key,
        reference,
        None, // the system is asking, so no owner check
        Utc::now(),
    )
    .await;

    match result {
        Ok(VerifyReport::StillPending) => {
            Err(AppError::Conflict("payment not confirmed yet".into()))
        }
        Ok(report) => {
            tracing::info!(reference, ?report, "webhook payment processed");
            Ok(())
        }
        // Not our payment. Retrying would never help.
        Err(AppError::NotFound(_)) => {
            tracing::warn!(reference, "webhook for an unknown reference");
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Save the event. `None` means this exact body was already saved.
async fn store(
    conn: &mut PgConnection,
    event_type: &str,
    body: &str,
) -> Result<Option<Uuid>, AppError> {
    let id = sqlx::query_scalar!(
        r#"
        INSERT INTO webhook_events (id, body_hash, event_type, body)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (body_hash) DO NOTHING
        RETURNING id
        "#,
        Uuid::now_v7(),
        hex::encode(Sha256::digest(body.as_bytes())),
        event_type,
        body,
    )
    .fetch_optional(&mut *conn)
    .await?;

    Ok(id)
}

async fn mark_processed(pool: &PgPool, id: Uuid) -> Result<(), AppError> {
    sqlx::query!(
        "UPDATE webhook_events SET processed_at = now() WHERE id = $1",
        id
    )
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_successful_charges_are_acted_on() {
        let json = serde_json::json!({ "data": { "reference": "pay-1" } });
        assert_eq!(charge_reference("charge.success", &json), Some("pay-1"));
        assert_eq!(charge_reference("transfer.success", &json), None);
    }

    #[sqlx::test]
    async fn a_repeated_event_is_not_saved_twice(pool: PgPool) {
        let mut conn = pool.acquire().await.unwrap();
        assert!(
            store(&mut conn, "charge.success", "{}")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store(&mut conn, "charge.success", "{}")
                .await
                .unwrap()
                .is_none()
        );
    }
}
