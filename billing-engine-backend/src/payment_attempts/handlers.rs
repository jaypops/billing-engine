use axum::{
    Json,
    extract::{Path, State},
};
use chrono::Utc;
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::checkout::{CheckoutResponse, initialize_checkout};
use super::orchestrate::{VerifyReport, verify_payment};
use crate::{
    auth::{extractor::AuthUser, owner_for},
    error::AppError,
    state::AppState,
};

/// Client-facing outcome of a payment verification.
///
/// The `status` value tells the frontend what to do next, not the internal
/// attempt state. It is intentionally decoupled from `VerifyReport`.
#[derive(Debug, Serialize, ToSchema)]
pub struct VerifyResponse {
    /// One of:
    /// - `activated`: success, subscription is live.
    /// - `already_paid`: success, nothing further to do.
    /// - `paid_not_activated`: money was taken but activation did not complete;
    /// - `failed`: payment failed; the client may offer a retry.
    /// - `still_pending`: payment is not yet confirmed; poll again later.
    /// - `under_review`: payment is being reviewed; inform the customer.
    pub status: String,
}

impl From<VerifyReport> for VerifyResponse {
    fn from(report: VerifyReport) -> Self {
        let status = match report {
            VerifyReport::Activated => "activated",
            VerifyReport::AlreadyPaid => "already_paid",
            VerifyReport::PaidNotActivated => "paid_not_activated",
            VerifyReport::Failed => "failed",
            VerifyReport::StillPending => "still_pending",
            VerifyReport::UnderReview => "under_review",
        };
        Self {
            status: status.to_string(),
        }
    }
}

#[utoipa::path(
    post,
    tag = "payments",
    path = "/subscriptions/{id}/pay",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Subscription id")),
    responses(
        (status = 200, description = "Checkout started", body = CheckoutResponse),
        (status = 400, description = "Plan is not active, or Paystack rejected the request"),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "Subscription not found or not owned by caller"),
        (status = 409, description = "Subscription is not pending, or a payment is already in progress"),
        (status = 500, description = "Paystack unavailable or internal error"),
    ),
)]
pub async fn pay(
    State(state): State<AppState>,
    AuthUser { user, .. }: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<CheckoutResponse>, AppError> {
    let checkout = initialize_checkout(&state.db, &state.paystack, id, owner_for(&user)).await?;
    Ok(Json(checkout))
}

#[utoipa::path(
    post,
    tag = "payments",
    path = "/payments/{reference}/verify",
    security(("bearer_auth" = [])),
    params(("reference" = String, Path, description = "Paystack payment reference")),
    responses(
        (status = 200, description = "Payment verified", body = VerifyResponse),
        (status = 400, description = "Paystack rejected the verification request"),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "Payment attempt not found or not owned by caller"),
        (status = 409, description = "Concurrent verification already in progress"),
        (status = 500, description = "Paystack unavailable or internal error"),
    ),
)]
pub async fn verify(
    State(state): State<AppState>,
    AuthUser { user, .. }: AuthUser,
    Path(reference): Path<String>,
) -> Result<Json<VerifyResponse>, AppError> {
    let report = verify_payment(
        &state.db,
        &state.paystack,
        &state.config.encryption_key,
        &reference,
        owner_for(&user),
        Utc::now(),
    )
    .await?;

    Ok(Json(report.into()))
}
