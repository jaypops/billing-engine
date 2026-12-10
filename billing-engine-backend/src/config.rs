use base64::{Engine, engine::general_purpose::STANDARD};

use crate::crypto::Key;

#[derive(Clone)]
pub struct Config {
    pub port: u16,
    pub database_url: String,
    pub paystack_secret_key: String,
    pub encryption_key: Key,
}

const DEFAULT_PORT: u16 = 3000;
const ENCRYPTION_KEY_VAR: &str = "AUTHORIZATION_ENCRYPTION_KEY";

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
        let encryption_key = decode_key(&read_required(ENCRYPTION_KEY_VAR));

        Config {
            port,
            database_url,
            paystack_secret_key,
            encryption_key,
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
        panic!("{ENCRYPTION_KEY_VAR} must decode to exactly 32 bytes (use `openssl rand -base64 32`)")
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
}