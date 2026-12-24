use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    auth::{
        extractor::{AdminUser, AuthUser},
        owner_for,
    },
    error::AppError,
    state::AppState,
};

use super::model::Subscription;
use super::service::SubscriptionService;

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateSubscriptionRequest {
    pub customer_id: Uuid,
    pub plan_id: Uuid,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SubscriptionResponse {
    #[serde(flatten)]
    pub subscription: Subscription,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ListSubscriptionsResponse {
    pub subscriptions: Vec<Subscription>,
}

fn service(state: &AppState) -> SubscriptionService {
    SubscriptionService::new(state.db.clone())
}

#[utoipa::path(
    post,
    tag = "subscriptions",
    path = "/subscriptions",
    security(("bearer_auth" = [])),
    request_body = CreateSubscriptionRequest,
    responses(
        (status = 201, description = "Subscription created", body = SubscriptionResponse),
        (status = 400, description = "Customer inactive, or plan missing/archived"),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "Customer not found or not owned by caller"),
        (status = 409, description = "Duplicate live subscription"),
    ),
)]
pub async fn create(
    State(state): State<AppState>,
    AuthUser { user, .. }: AuthUser,
    Json(req): Json<CreateSubscriptionRequest>,
) -> Result<(StatusCode, Json<SubscriptionResponse>), AppError> {
    let subscription = service(&state)
        .create(req.customer_id, req.plan_id, owner_for(&user), Utc::now())
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(SubscriptionResponse { subscription }),
    ))
}

#[utoipa::path(
    get,
    tag = "subscriptions",
    path = "/subscriptions/{id}",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Subscription id")),
    responses(
        (status = 200, description = "Subscription", body = SubscriptionResponse),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "Not found"),
    ),
)]
pub async fn get(
    State(state): State<AppState>,
    AuthUser { user, .. }: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<SubscriptionResponse>, AppError> {
    let subscription = service(&state).get(id, owner_for(&user)).await?;
    Ok(Json(SubscriptionResponse { subscription }))
}

#[utoipa::path(
    get,
    tag = "subscriptions",
    path = "/subscriptions",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Subscriptions", body = ListSubscriptionsResponse),
        (status = 401, description = "Unauthorized"),
    ),
)]
pub async fn list(
    State(state): State<AppState>,
    AuthUser { user, .. }: AuthUser,
) -> Result<Json<ListSubscriptionsResponse>, AppError> {
    let subscriptions = service(&state).list(owner_for(&user)).await?;
    Ok(Json(ListSubscriptionsResponse { subscriptions }))
}

// #[utoipa::path(
//     post,
//     tag = "subscriptions",
//     path = "/subscriptions/{id}/activate",
//     security(("bearer_auth" = [])),
//     params(("id" = Uuid, Path, description = "Subscription id")),
//     responses(
//         (status = 200, description = "Subscription activated", body = SubscriptionResponse),
//         (status = 401, description = "Unauthorized"),
//         (status = 403, description = "Admin only"),
//         (status = 404, description = "Not found"),
//         (status = 409, description = "Invalid status for activation"),
//     ),
// )]
// pub async fn activate(
//     State(state): State<AppState>,
//     AdminUser(_auth): AdminUser,
//     Path(id): Path<Uuid>,
// ) -> Result<Json<SubscriptionResponse>, AppError> {
//     let mut tx = state.db.begin().await?;
//     let subscription = SubscriptionService::activate_pending(&mut tx, id, None, Utc::now()).await?;
//     tx.commit().await?;
//     Ok(Json(SubscriptionResponse { subscription }))
// }
