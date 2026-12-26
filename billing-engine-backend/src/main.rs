use crate::{config::Config, paystack::client::PaystackClient};
use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

mod auth;
mod config;
mod crypto;
mod error;
mod invoices;
mod jobs;
mod mailer;
mod money;
mod payment_attempts;
mod paystack;
mod routes;
mod saved_authorizations;
mod state;
mod subscription;
#[cfg(test)]
mod test_support;
mod webhooks;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();

    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = Config::from_env();
    let port = config.port;

    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&config.database_url)
        .await?;

    sqlx::migrate!().run(&pool).await?;

    let paystack_secret_key = config.paystack_secret_key.clone();
    let mailer = mailer::Mailer::from_config(&config.mail);
    let google = auth::google::GoogleVerifier::new(config.google_client_id.clone());
    let purge_pool = pool.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            tick.tick().await;
            let queued = match purge_pool.acquire().await {
                Ok(mut conn) => {
                    jobs::enqueue(&mut conn, jobs::PURGE_RATE_LIMITS, "", chrono::Utc::now()).await
                }
                Err(err) => Err(err.into()),
            };
            if let Err(err) = queued {
                tracing::warn!(?err, "could not queue the rate-limit purge");
            }
        }
    });

    let state = state::AppState {
        config,
        db: pool,
        paystack: PaystackClient::new(paystack_secret_key),
        mailer,
        google,
    };
    tokio::spawn(jobs::worker(state.clone()));
    let app = routes::app().with_state(state);

    let addr = format!("0.0.0.0:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("listening on {addr}");

    // Connection info is how the rate limiter learns the client's IP address.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await?;

    Ok(())
}
