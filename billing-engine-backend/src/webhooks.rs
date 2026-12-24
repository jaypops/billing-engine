use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    error::AppError,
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
        (status = 200, description = "Event handled"),
        (status = 400, description = "Not a Paystack event"),
        (status = 401, description = "Bad signature"),
        (status = 409, description = "Not confirmed yet, send again"),
        (status = 500, description = "Failed, send again"),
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

    let event = store(&state.db, event_type, text).await?;
    if event.processed_at.is_some() {
        return Ok(StatusCode::OK);
    }

    // An error here leaves the event unprocessed, and Paystack sends it again.
    if let Some(reference) = charge_reference(event_type, &json) {
        process_charge(&state, reference).await?;
    }
    mark_processed(&state.db, event.id).await?;

    Ok(StatusCode::OK)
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

struct StoredEvent {
    id: Uuid,
    processed_at: Option<DateTime<Utc>>,
}

/// Save the event, or return the row already saved for this exact body.
async fn store(pool: &PgPool, event_type: &str, body: &str) -> Result<StoredEvent, AppError> {
    let event = sqlx::query_as!(
        StoredEvent,
        r#"
        INSERT INTO webhook_events (id, body_hash, event_type, body)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (body_hash) DO UPDATE SET body_hash = EXCLUDED.body_hash
        RETURNING id AS "id!", processed_at AS "processed_at?"
        "#,
        Uuid::now_v7(),
        hex::encode(Sha256::digest(body.as_bytes())),
        event_type,
        body,
    )
    .fetch_one(pool)
    .await?;

    Ok(event)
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
    async fn a_repeat_finds_the_first_row_and_its_state(pool: PgPool) {
        let first = store(&pool, "charge.success", "{}").await.unwrap();
        assert!(first.processed_at.is_none());
        mark_processed(&pool, first.id).await.unwrap();

        let again = store(&pool, "charge.success", "{}").await.unwrap();
        assert_eq!(again.id, first.id);
        assert!(again.processed_at.is_some());
    }
}
