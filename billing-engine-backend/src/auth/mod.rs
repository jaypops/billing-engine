use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

pub mod extractor;
pub mod password;
pub mod session;
pub mod codes;
pub mod code_service;
pub mod flows;
pub mod rate_limit;
pub mod client_ip;

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CurrentUser {
    pub id: Uuid,
    pub email: String,
    pub is_admin: bool,
}

pub fn owner_for(user: &crate::auth::CurrentUser) -> Option<Uuid> {
    if user.is_admin { None } else { Some(user.id) }
}
