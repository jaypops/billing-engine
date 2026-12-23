use crate::{config::Config, mailer::Mailer, paystack::client::PaystackClient};
use sqlx::PgPool;

#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub db: PgPool,
    pub paystack: PaystackClient,
    pub mailer: Mailer,
    pub google: crate::auth::google::GoogleVerifier,
}
