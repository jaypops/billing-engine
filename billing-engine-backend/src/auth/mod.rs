use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

pub mod client_ip;
pub mod code_service;
pub mod codes;
pub mod extractor;
pub mod flows;
pub mod google;
pub mod password;
pub mod rate_limit;
pub mod session;
pub mod social;

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CurrentUser {
    pub id: Uuid,
    pub email: String,
    pub is_admin: bool,
}

pub fn owner_for(user: &crate::auth::CurrentUser) -> Option<Uuid> {
    if user.is_admin { None } else { Some(user.id) }
}
