use axum::{
    Json,
    extract::{Path, State},
};
use uuid::Uuid;

use crate::{
    auth::{extractor::AuthUser, owner_for},
    error::AppError,
    state::AppState,
};

use super::checkout::{CheckoutResponse, initialize_checkout};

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
