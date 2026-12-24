use crate::auth::codes::CodeKey;
use crate::crypto::Key;
use base64::{Engine, engine::general_purpose::STANDARD};

#[derive(Clone)]
pub enum MailConfig {
    Plunk { api_key: String },
    Log,
}

#[derive(Clone)]
pub struct Config {
    pub port: u16,
    pub database_url: String,
    pub paystack_secret_key: String,
    pub encryption_key: Key,
    pub code_key: CodeKey,
    pub mail: MailConfig,
    pub client_ip_header: Option<String>,
    pub google_client_id: String,
    pub paystack_webhook_secret: String,
}

const DEFAULT_PORT: u16 = 3000;
const ENCRYPTION_KEY_VAR: &str = "AUTHORIZATION_ENCRYPTION_KEY";
const CODE_KEY_VAR: &str = "ONE_TIME_CODE_HMAC_KEY";

impl Config {
    pub fn from_env() -> Self {
        let port = match std::env::var("PORT") {
            Ok(v) => v.trim().parse::<u16>().expect("PORT must be a valid u16"),
            Err(_) => DEFAULT_PORT,
        };

        let database_url = read_required("DATABASE_URL");
        let paystack_secret_key = read_required("PAYSTACK_SECRET_KEY");
        let encryption_key = decode_key(&read_required(ENCRYPTION_KEY_VAR));
        let code_key = decode_code_key(&read_required(CODE_KEY_VAR));
        let google_client_id = parse_google_client_id(&read_required("GOOGLE_CLIENT_ID"));
        let paystack_webhook_secret = read_required("PAYSTACK_WEBHOOK_SECRET");
        let mail = mail_config_from(
            std::env::var("MAILER").ok().as_deref(),
            std::env::var("APP_ENV").ok().as_deref(),
            || read_required("PLUNK_API_KEY"),
        );
        let client_ip_header = std::env::var("CLIENT_IP_HEADER")
            .ok()
            .map(|v| v.trim().to_lowercase())
            .filter(|v| !v.is_empty());

        Config {
            port,
            database_url,
            paystack_secret_key,
            encryption_key,
            code_key,
            mail,
            client_ip_header,
            google_client_id,
            paystack_webhook_secret,
        }
    }
}

fn read_required(key: &str) -> String {
    let raw = std::env::var(key).unwrap_or_else(|_| panic!("{key} must be set in the environment"));
    let trimmed = raw.trim();
    assert!(
        !trimmed.is_empty(),
        "{key} is set but empty (after trimming whitespace); \
         check your .env for a stray space, newline, or trailing '='"
    );
    trimmed.to_string()
}

/// `MAILER=plunk` (the default) or `MAILER=log`. The log mailer prints live
/// one-time codes, so it is refused when `APP_ENV=production`.
fn mail_config_from(
    mode: Option<&str>,
    app_env: Option<&str>,
    plunk_api_key: impl FnOnce() -> String,
) -> MailConfig {
    match mode.map(str::trim).unwrap_or("plunk") {
        "plunk" => MailConfig::Plunk {
            api_key: plunk_api_key(),
        },
        "log" => {
            assert!(
                !app_env.is_some_and(|e| e.trim().eq_ignore_ascii_case("production")),
                "MAILER=log prints one-time codes to the console and must not be used \
                 when APP_ENV=production"
            );
            MailConfig::Log
        }
        other => panic!("MAILER must be 'plunk' or 'log', got '{other}'"),
    }
}

fn parse_google_client_id(raw: &str) -> String {
    assert!(
        raw.ends_with(".apps.googleusercontent.com"),
        "GOOGLE_CLIENT_ID must look like 1234-abc.apps.googleusercontent.com \
         (is this the client secret or the wrong value?)"
    );
    raw.to_string()
}

/// Base64 text -> 32 raw bytes -> `Key`. Panics at startup if either step
/// fails, so a bad key is found on boot, not when the first customer pays.
///
/// The panic messages deliberately do not include the underlying error:
/// base64's decode error can name a byte of the input, and this is a secret.
fn decode_key(raw: &str) -> Key {
    let bytes = STANDARD
        .decode(raw)
        .unwrap_or_else(|_| panic!("{ENCRYPTION_KEY_VAR} must be valid base64"));
    Key::new(&bytes).unwrap_or_else(|_| {
        panic!(
            "{ENCRYPTION_KEY_VAR} must decode to exactly 32 bytes (use `openssl rand -base64 32`)"
        )
    })
}

fn decode_code_key(raw: &str) -> CodeKey {
    let bytes = STANDARD
        .decode(raw)
        .unwrap_or_else(|_| panic!("{CODE_KEY_VAR} must be valid base64"));
    CodeKey::new(&bytes).unwrap_or_else(|_| {
        panic!("{CODE_KEY_VAR} must decode to exactly 32 bytes (use `openssl rand -base64 32`)")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_valid_key_decodes() {
        let raw = STANDARD.encode([0x42u8; 32]);
        let _key = decode_key(&raw);
    }

    #[test]
    #[should_panic(expected = "must be valid base64")]
    fn bad_base64_panics() {
        decode_key("not base64 !!!");
    }

    #[test]
    #[should_panic(expected = "exactly 32 bytes")]
    fn wrong_length_panics() {
        decode_key(&STANDARD.encode([0x42u8; 16]));
    }

    #[test]
    fn a_valid_code_key_decodes() {
        let raw = STANDARD.encode([0x55u8; 32]);
        let _key = decode_code_key(&raw);
    }

    #[test]
    #[should_panic(expected = "exactly 32 bytes")]
    fn wrong_length_code_key_panics() {
        decode_code_key(&STANDARD.encode([0x55u8; 16]));
    }

    #[test]
    fn mailer_defaults_to_plunk() {
        let cfg = mail_config_from(None, None, || "key".to_string());
        assert!(matches!(cfg, MailConfig::Plunk { .. }));
    }

    #[test]
    fn log_mailer_works_in_development_without_a_plunk_key() {
        let cfg = mail_config_from(Some("log"), Some("development"), || {
            panic!("the Plunk key must not be read in log mode")
        });
        assert!(matches!(cfg, MailConfig::Log));
    }

    #[test]
    #[should_panic(expected = "must not be used")]
    fn log_mailer_is_refused_in_production() {
        mail_config_from(Some("log"), Some("production"), || "key".to_string());
    }

    #[test]
    #[should_panic(expected = "must be 'plunk' or 'log'")]
    fn unknown_mailer_panics() {
        mail_config_from(Some("smtp"), None, || "key".to_string());
    }
    #[test]
    fn a_google_client_id_is_accepted() {
        let id = parse_google_client_id("123-abc.apps.googleusercontent.com");
        assert_eq!(id, "123-abc.apps.googleusercontent.com");
    }

    #[test]
    #[should_panic(expected = "must look like")]
    fn something_else_is_refused() {
        parse_google_client_id("GOCSPX-not-a-client-id");
    }
}
