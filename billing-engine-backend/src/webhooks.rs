use axum::{body::Bytes, extract::State, http::{HeaderMap, StatusCode}};
use chrono::Utc;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{error::AppError, paystack::signature, state::AppState};

#[utoipa::path(
    post,
    path = "/webhooks/paystack",
        tag = "webhooks",
    request_body(content = String, content_type = "application/json"),
    responses(
        (status = 200, description = "Event stored"),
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

    store(&state.db, &body).await?;
    Ok(StatusCode::OK)
}

/// Save the event. Returns false if this exact body was already saved.
async fn store(pool: &PgPool, body: &[u8]) -> Result<bool, AppError> {
    let invalid = || AppError::Validation("invalid event".into());
    let text = std::str::from_utf8(body).map_err(|_| invalid())?;
    let json: serde_json::Value = serde_json::from_str(text).map_err(|_| invalid())?;
    let event_type = json["event"].as_str().ok_or_else(invalid)?;

    let result = sqlx::query!(
        r#"
        INSERT INTO webhook_events (id, body_hash, event_type, body)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (body_hash) DO NOTHING
        "#,
        Uuid::now_v7(),
        hex::encode(Sha256::digest(body)),
        event_type,
        text,
    )
    .execute(pool)
    .await?;

    Ok(result.rows_affected() == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[sqlx::test]
    async fn a_repeated_event_is_stored_once(pool: PgPool) {
        let body = br#"{"event":"charge.success"}"#;
        assert!(store(&pool, body).await.unwrap());
        assert!(!store(&pool, body).await.unwrap());
    }
}