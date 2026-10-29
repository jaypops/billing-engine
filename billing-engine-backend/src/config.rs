#[derive(Clone)]
pub struct Config {
    pub port: u16,
    pub database_url: String,
    pub paystack_secret_key: String,
    pub auth_encryption_key: String,
}

const DEFAULT_PORT: u16 = 3000;

impl Config {
    pub fn from_env() -> Self {
        let port = match std::env::var("PORT") {
            Ok(v) => v
                .trim()
                .parse::<u16>()
                .expect("PORT must be a valid u16"),
            Err(_) => DEFAULT_PORT,
        };

        let database_url = read_required("DATABASE_URL");
        let paystack_secret_key = read_required("PAYSTACK_SECRET_KEY");
        let auth_encryption_key = read_required("AUTHORIZATION_ENCRYPTION_KEY");

        Config {
            port,
            database_url,
            paystack_secret_key,
            auth_encryption_key,    
        }
    }
}

fn read_required(key: &str) -> String {
    let raw = std::env::var(key)
        .unwrap_or_else(|_| panic!("{key} must be set in the environment"));
    let trimmed = raw.trim();
    assert!(
        !trimmed.is_empty(),
        "{key} is set but empty (after trimming whitespace); \
         check your .env for a stray space, newline, or trailing '='"
    );
    trimmed.to_string()
}