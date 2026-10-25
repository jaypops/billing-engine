use crate::{config::Config, paystack::client::PaystackClient};
use sqlx::PgPool;

#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub db: PgPool,   
    pub paystack: PaystackClient,
}