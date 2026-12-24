//! Verifying Google ID tokens.
//!
//! The token is a JWT signed by Google. We check the signature against
//! Google's published keys (fetched, cached, refreshed when an unknown key id
//! shows up), then the issuer, the audience (our client ID, so a token meant
//! for another app cannot sign in here), the expiry, and that a subject and
//! email are present. Only RS256 is accepted, and the algorithm is checked
//! before any key is fetched.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde::Deserialize;

use crate::error::AppError;

const GOOGLE_JWKS_URL: &str = "https://www.googleapis.com/oauth2/v3/certs";
const GOOGLE_ISSUERS: [&str; 2] = ["https://accounts.google.com", "accounts.google.com"];
const KEY_MAX_AGE: Duration = Duration::from_secs(6 * 60 * 60);
/// An unknown key id triggers a refetch, at most this often, so a stream of
/// forged tokens cannot make us hammer Google.
const MIN_REFRESH_GAP: Duration = Duration::from_secs(60);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GoogleError {
    /// Bad signature, wrong audience or issuer, expired, malformed, and so on.
    #[error("invalid Google credential")]
    InvalidToken,
    /// We could not get Google's keys.
    #[error("could not reach Google")]
    Unavailable,
}

impl From<GoogleError> for AppError {
    fn from(err: GoogleError) -> Self {
        match err {
            GoogleError::InvalidToken => AppError::Unauthorized("invalid Google credential".into()),
            GoogleError::Unavailable => {
                AppError::Internal("could not fetch Google's signing keys".into())
            }
        }
    }
}

/// What we trust from a verified token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleIdentity {
    /// Google's stable user id. Never changes; emails can.
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Flag {
    Bool(bool),
    Text(String),
}

impl Flag {
    fn is_true(&self) -> bool {
        match self {
            Flag::Bool(b) => *b,
            Flag::Text(s) => s == "true",
        }
    }
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<Flag>,
}

#[derive(Default)]
struct KeyCache {
    keys: Option<JwkSet>,
    fetched_at: Option<Instant>,
    last_attempt: Option<Instant>,
}

#[derive(Clone)]
pub struct GoogleVerifier {
    client_id: String,
    jwks_url: String,
    http: reqwest::Client,
    cache: Arc<Mutex<KeyCache>>,
}

impl GoogleVerifier {
    pub fn new(client_id: String) -> Self {
        Self::with_jwks_url(client_id, GOOGLE_JWKS_URL.to_string())
    }

    pub fn with_jwks_url(client_id: String, jwks_url: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .expect("reqwest client should build");
        Self {
            client_id,
            jwks_url,
            http,
            cache: Arc::new(Mutex::new(KeyCache::default())),
        }
    }

    pub async fn verify(&self, token: &str) -> Result<GoogleIdentity, GoogleError> {
        let header = decode_header(token).map_err(|_| GoogleError::InvalidToken)?;
        // Checked before any key lookup: nothing else is ever accepted.
        if header.alg != Algorithm::RS256 {
            return Err(GoogleError::InvalidToken);
        }
        let kid = header.kid.ok_or(GoogleError::InvalidToken)?;
        let key = self.key_for(&kid).await?;
        verify_with_key(token, &key, Algorithm::RS256, &self.client_id)
    }

    async fn key_for(&self, kid: &str) -> Result<DecodingKey, GoogleError> {
        if let Some(key) = self.cached_key(kid) {
            return Ok(key);
        }
        self.refresh_if_allowed().await?;
        match self.cached_key(kid) {
            Some(key) => Ok(key),
            None if self.has_fresh_keys() => Err(GoogleError::InvalidToken),
            None => Err(GoogleError::Unavailable),
        }
    }

    fn has_fresh_keys(&self) -> bool {
        let cache = self.cache.lock().unwrap();
        cache.keys.is_some() && cache.fetched_at.is_some_and(|t| t.elapsed() < KEY_MAX_AGE)
    }

    fn cached_key(&self, kid: &str) -> Option<DecodingKey> {
        let cache = self.cache.lock().unwrap();
        if !cache.fetched_at.is_some_and(|t| t.elapsed() < KEY_MAX_AGE) {
            return None;
        }
        let jwk = cache.keys.as_ref()?.find(kid)?;
        DecodingKey::from_jwk(jwk).ok()
    }

    async fn refresh_if_allowed(&self) -> Result<(), GoogleError> {
        {
            let mut cache = self.cache.lock().unwrap();
            if cache
                .last_attempt
                .is_some_and(|t| t.elapsed() < MIN_REFRESH_GAP)
            {
                return Ok(());
            }
            cache.last_attempt = Some(Instant::now());
        }
        let keys = self.fetch_jwks().await?;
        let mut cache = self.cache.lock().unwrap();
        cache.keys = Some(keys);
        cache.fetched_at = Some(Instant::now());
        Ok(())
    }

    async fn fetch_jwks(&self) -> Result<JwkSet, GoogleError> {
        let response = self.http.get(&self.jwks_url).send().await.map_err(|e| {
            tracing::warn!(error = %e, "fetching Google's signing keys failed");
            GoogleError::Unavailable
        })?;
        if !response.status().is_success() {
            tracing::warn!(status = %response.status(), "Google's key endpoint refused the request");
            return Err(GoogleError::Unavailable);
        }
        response.json::<JwkSet>().await.map_err(|e| {
            tracing::warn!(error = %e, "Google's signing keys were not understood");
            GoogleError::Unavailable
        })
    }
}

/// Signature, issuer, audience, expiry and required claims, for a given key
/// and algorithm. Production always passes RS256 and a Google key; the tests
/// pass a shared-secret algorithm so they need no RSA key pair.
fn verify_with_key(
    token: &str,
    key: &DecodingKey,
    alg: Algorithm,
    client_id: &str,
) -> Result<GoogleIdentity, GoogleError> {
    let mut validation = Validation::new(alg);
    validation.set_audience(&[client_id]);
    validation.set_issuer(&GOOGLE_ISSUERS);
    validation.set_required_spec_claims(&["exp", "aud", "iss", "sub"]);

    let data = decode::<Claims>(token, key, &validation).map_err(|e| {
        tracing::debug!(error = %e, "Google token rejected");
        GoogleError::InvalidToken
    })?;
    let claims = data.claims;

    let email = claims
        .email
        .filter(|e| !e.is_empty())
        .ok_or(GoogleError::InvalidToken)?;
    Ok(GoogleIdentity {
        subject: claims.sub,
        email,
        email_verified: claims.email_verified.is_some_and(|f| f.is_true()),
    })
}

#[cfg(test)]
mod tests {
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::{Value, json};

    use super::*;

    const SECRET: &[u8] = b"test-secret-not-a-google-key";
    const CLIENT_ID: &str = "123-abc.apps.googleusercontent.com";

    fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    fn valid_claims() -> Value {
        json!({
            "iss": "https://accounts.google.com",
            "aud": CLIENT_ID,
            "sub": "1234567890",
            "email": "bob@example.com",
            "email_verified": true,
            "exp": now() + 3600,
        })
    }

    fn sign(claims: &Value, alg: Algorithm) -> String {
        encode(&Header::new(alg), claims, &EncodingKey::from_secret(SECRET)).unwrap()
    }

    fn check(claims: &Value) -> Result<GoogleIdentity, GoogleError> {
        verify_with_key(
            &sign(claims, Algorithm::HS256),
            &DecodingKey::from_secret(SECRET),
            Algorithm::HS256,
            CLIENT_ID,
        )
    }

    #[test]
    fn a_valid_token_is_accepted() {
        assert_eq!(
            check(&valid_claims()),
            Ok(GoogleIdentity {
                subject: "1234567890".into(),
                email: "bob@example.com".into(),
                email_verified: true,
            })
        );
    }

    #[test]
    fn both_google_issuer_spellings_are_accepted() {
        let mut c = valid_claims();
        c["iss"] = json!("accounts.google.com");
        assert!(check(&c).is_ok());
    }

    #[test]
    fn another_issuer_is_rejected() {
        let mut c = valid_claims();
        c["iss"] = json!("https://evil.example.com");
        assert_eq!(check(&c), Err(GoogleError::InvalidToken));
    }

    #[test]
    fn a_token_for_another_app_is_rejected() {
        let mut c = valid_claims();
        c["aud"] = json!("999-other.apps.googleusercontent.com");
        assert_eq!(check(&c), Err(GoogleError::InvalidToken));
    }

    #[test]
    fn an_expired_token_is_rejected() {
        let mut c = valid_claims();
        c["exp"] = json!(now() - 3600);
        assert_eq!(check(&c), Err(GoogleError::InvalidToken));
    }

    #[test]
    fn missing_required_claims_are_rejected() {
        for field in ["sub", "email", "exp", "aud", "iss"] {
            let mut c = valid_claims();
            c.as_object_mut().unwrap().remove(field);
            assert_eq!(check(&c), Err(GoogleError::InvalidToken), "missing {field}");
        }
    }

    #[test]
    fn an_empty_email_is_rejected() {
        let mut c = valid_claims();
        c["email"] = json!("");
        assert_eq!(check(&c), Err(GoogleError::InvalidToken));
    }

    #[test]
    fn email_verified_is_reported_not_enforced_here() {
        let mut c = valid_claims();
        c["email_verified"] = json!(false);
        assert!(!check(&c).unwrap().email_verified);

        c.as_object_mut().unwrap().remove("email_verified");
        assert!(
            !check(&c).unwrap().email_verified,
            "missing means not verified"
        );

        c["email_verified"] = json!("true");
        assert!(
            check(&c).unwrap().email_verified,
            "the string form is accepted"
        );
    }

    #[test]
    fn a_bad_signature_is_rejected() {
        let token = sign(&valid_claims(), Algorithm::HS256);
        let result = verify_with_key(
            &token,
            &DecodingKey::from_secret(b"a-different-secret"),
            Algorithm::HS256,
            CLIENT_ID,
        );
        assert_eq!(result, Err(GoogleError::InvalidToken));
    }

    #[test]
    fn a_different_algorithm_than_expected_is_rejected() {
        let token = sign(&valid_claims(), Algorithm::HS256);
        let result = verify_with_key(
            &token,
            &DecodingKey::from_secret(SECRET),
            Algorithm::HS384,
            CLIENT_ID,
        );
        assert_eq!(result, Err(GoogleError::InvalidToken));
    }

    // These never reach the network: they fail on the header, before any key lookup.

    fn offline_verifier() -> GoogleVerifier {
        GoogleVerifier::with_jwks_url(CLIENT_ID.into(), "http://127.0.0.1:9/never".into())
    }

    #[tokio::test]
    async fn garbage_is_rejected_without_fetching_keys() {
        assert_eq!(
            offline_verifier().verify("garbage").await,
            Err(GoogleError::InvalidToken)
        );
    }

    #[tokio::test]
    async fn the_none_algorithm_is_rejected() {
        // {"alg":"none","typ":"JWT"} . {"sub":"x"} . (no signature)
        let token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ4In0.";
        assert_eq!(
            offline_verifier().verify(token).await,
            Err(GoogleError::InvalidToken)
        );
    }

    #[tokio::test]
    async fn a_shared_secret_algorithm_is_rejected_by_the_real_entry_point() {
        let token = sign(&valid_claims(), Algorithm::HS256);
        assert_eq!(
            offline_verifier().verify(&token).await,
            Err(GoogleError::InvalidToken)
        );
    }

    /// Real network call. Run deliberately:
    /// cargo test google_keys_real_fetch -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn google_keys_real_fetch() {
        let keys = GoogleVerifier::new(CLIENT_ID.into())
            .fetch_jwks()
            .await
            .unwrap();
        assert!(!keys.keys.is_empty());
    }
}
